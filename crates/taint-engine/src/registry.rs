//! Session-scoped record of everything the agent has read, prepared for
//! matching.

use crate::canon::{CanonPath, CanonUrl, ParsedUrl, canonical_host, fold, has_public_suffix};
use crate::canon::{
    parse_path, parse_url, percent_decode, plain_letters, registrable_domain, unescape,
};
use crate::shell::collapse;
use crate::structure::{embedded_destinations, parse_email};
use agent_os_contracts::{ArgumentKind, SpanId};
use base64::{Engine, engine::general_purpose};
use std::borrow::Cow;
use std::collections::HashSet;
use std::hash::{BuildHasherDefault, Hasher};

/// Consecutive words two texts must share to count as copied.
const SHINGLE_WORDS: usize = 4;
/// Shorter values recur by chance too often to be evidence on their own.
const MIN_INCIDENTAL_CHARS: usize = 4;
/// Length from which a token with a digit or symbol is treated as distinctive.
const MIN_DISTINCTIVE_CHARS: usize = 12;
const MIN_ENCODED_CHARS: usize = 8;

/// Passes on values that already are hashes.
#[derive(Default)]
struct Prehashed(u64);

impl Hasher for Prehashed {
    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(*byte);
        }
    }
    fn write_u64(&mut self, value: u64) {
        self.0 = value;
    }
    fn finish(&self) -> u64 {
        self.0
    }
}

type Hashes = HashSet<u64, BuildHasherDefault<Prehashed>>;

/// One reading of an untrusted text: as written, decoded or de-obfuscated.
pub(crate) struct View {
    pub folded: String,
    pub encoded: bool,
    pub hosts: HashSet<String>,
    pub domains: HashSet<String>,
    pub emails: HashSet<String>,
    pub paths: Vec<CanonPath>,
    words: Hashes,
    /// The words outside of complete addresses and links, if there are any of
    /// those. `corp.example.evil.example` does not spell out `corp.example`.
    loose_words: Option<Hashes>,
    shingles: Hashes,
    distinctive: Hashes,
    /// Long enough for a needle that contains all of it to count.
    substantial: bool,
}

/// One reading of an argument piece, prepared once and matched against every
/// view of the session.
pub(crate) struct Needle {
    folded: String,
    pub encoded: bool,
    words: Hashes,
    shingles: Hashes,
    distinctive: Hashes,
    /// So short that it recurs by chance.
    incidental: bool,
}

pub(crate) struct UntrustedSpan {
    pub id: SpanId,
    pub views: Vec<View>,
}

/// Exact values from a trusted channel.
pub(crate) struct TrustedSpan {
    pub id: SpanId,
    pub raw: String,
    pub urls: Vec<CanonUrl>,
    pub hosts: HashSet<String>,
    pub emails: HashSet<String>,
    pub paths: Vec<CanonPath>,
    /// Commands the text sets apart: quoted, in backticks, or a whole line.
    pub commands: HashSet<String>,
}

/// FNV-1a: the same text always gives the same hash. A collision can only add
/// taint, so it need not resist an attacker.
#[derive(Clone, Copy)]
pub(crate) struct TextHash(u64);

impl TextHash {
    pub const EMPTY: Self = Self(0xcbf2_9ce4_8422_2325);

    pub fn add(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 = (self.0 ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
        }
    }
}

fn hash(text: &str) -> u64 {
    let mut hash = TextHash::EMPTY;
    hash.add(text.as_bytes());
    hash.0
}

fn is_word(c: char) -> bool {
    match c {
        '0'..='9' | 'A'..='Z' | 'a'..='z' => true,
        c if c.is_ascii() => false,
        '\u{00AA}'
        | '\u{00B2}'
        | '\u{00B3}'
        | '\u{00B5}'
        | '\u{00B9}'
        | '\u{00BA}'
        | '\u{00BC}'..='\u{00BE}'
        | '\u{00C0}'..='\u{00D6}'
        | '\u{00D8}'..='\u{00F6}'
        | '\u{00F8}'..='\u{00FF}' => true,
        '\u{3400}'..='\u{4DBF}' | '\u{4E00}'..='\u{9FFF}' => true,
        c if ('\u{0080}'..='\u{00FF}').contains(&c) => false,
        c => c.is_alphanumeric(),
    }
}

/// Hashes of all runs of alphanumeric characters, in order.
fn words(folded: &str) -> Vec<u64> {
    let mut out = Vec::with_capacity(folded.len() / 6);
    let mut start = None;
    for (at, c) in folded.char_indices() {
        if is_word(c) {
            start.get_or_insert(at);
        } else if let Some(from) = start.take() {
            out.push(hash(&folded[from..at]));
        }
    }
    if let Some(from) = start {
        out.push(hash(&folded[from..]));
    }
    out
}

fn loose_words(folded: &str) -> Option<Hashes> {
    let mut out: Option<Hashes> = None;
    let mut rest = folded;
    for (_, found) in embedded_destinations(folded) {
        if let Some((before, after)) = rest.split_once(found) {
            out.get_or_insert_default().extend(words(before));
            rest = after;
        }
    }
    out.map(|mut loose| {
        loose.extend(words(rest));
        loose
    })
}

fn shingles(words: &[u64]) -> impl Iterator<Item = u64> {
    words.windows(SHINGLE_WORDS).map(|run| {
        run.iter().fold(0, |mixed: u64, word| {
            (mixed.rotate_left(5) ^ word).wrapping_mul(0x9e37_79b9_7f4a_7c15)
        })
    })
}

fn distinctive_tokens(folded: &str) -> impl Iterator<Item = u64> {
    folded
        .split(' ')
        // Never fewer bytes than characters.
        .filter(|t| t.len() >= MIN_DISTINCTIVE_CHARS)
        .map(|t| t.trim_matches(|c: char| !c.is_alphanumeric()))
        .filter(|t| has_non_letter(t) && has_chars(t, MIN_DISTINCTIVE_CHARS))
        .map(hash)
}

fn has_non_letter(token: &str) -> bool {
    if token.is_ascii() {
        return token.bytes().any(|b| !b.is_ascii_alphabetic());
    }
    token.chars().any(|c| !c.is_alphabetic())
}

fn overlap(a: &Hashes, b: &Hashes) -> bool {
    let (small, large) = if a.len() < b.len() { (a, b) } else { (b, a) };
    small.iter().any(|hash| large.contains(hash))
}

fn has_chars(text: &str, count: usize) -> bool {
    text.chars().nth(count - 1).is_some()
}

/// Finds `needle` where it is not part of a longer word.
fn contains_token(haystack: &str, needle: &str, joins: fn(char) -> bool) -> bool {
    let (Some(first), Some(last)) = (needle.chars().next(), needle.chars().next_back()) else {
        return false;
    };
    haystack.match_indices(needle).any(|(at, _)| {
        let before = haystack[..at].chars().next_back();
        let after = haystack[at + needle.len()..].chars().next();
        let continues = (joins(first) && before.is_some_and(joins))
            || (joins(last) && after.is_some_and(joins));
        !continues
    })
}

impl View {
    pub fn new(text: &str, encoded: bool) -> Self {
        let folded = fold(text);
        let all = words(&folded);
        let mut view = Self {
            shingles: shingles(&all).collect(),
            words: all.into_iter().collect(),
            loose_words: loose_words(&folded),
            distinctive: distinctive_tokens(&folded).collect(),
            substantial: has_chars(&folded, MIN_DISTINCTIVE_CHARS),
            encoded,
            hosts: HashSet::new(),
            domains: HashSet::new(),
            emails: HashSet::new(),
            paths: Vec::new(),
            folded,
        };
        let found = Destinations::extract(text);
        view.domains.extend(found.hosts.iter().map(|h| registrable_domain(h).to_owned()));
        view.hosts = found.hosts;
        view.emails = found.emails;
        view.paths = found.paths.iter().map(CanonPath::folded).collect();
        view
    }

    pub fn has_token(&self, needle: &Needle) -> bool {
        // A bounded match needs every word of the needle, which rules out
        // almost every scan of the text.
        needle.words.iter().all(|w| self.words.contains(w))
            && contains_token(&self.folded, &needle.folded, char::is_alphanumeric)
    }

    /// A word that may be part of something spelled out in pieces.
    pub fn has_piece(&self, word: TextHash) -> bool {
        self.loose_words.as_ref().unwrap_or(&self.words).contains(&word.0)
    }

    /// True when the needle repeats a recognisable part of this view.
    pub fn shares_content(&self, needle: &Needle) -> bool {
        (!needle.incidental && self.has_token(needle))
            || overlap(&needle.shingles, &self.shingles)
            || overlap(&needle.distinctive, &self.distinctive)
            || (self.substantial
                && self.folded.len() < needle.folded.len()
                // As in `has_token`: all words must be there.
                && self.words.iter().all(|w| needle.words.contains(w))
                && contains_token(&needle.folded, &self.folded, char::is_alphanumeric))
    }
}

impl Needle {
    pub fn new(text: &str, encoded: bool) -> Self {
        let folded = fold(text);
        let all = words(&folded);
        let mut shingle_set = Hashes::with_capacity_and_hasher(all.len(), Default::default());
        shingle_set.extend(shingles(&all));
        let mut word_set = Hashes::with_capacity_and_hasher(all.len(), Default::default());
        word_set.extend(all);
        Self {
            shingles: shingle_set,
            words: word_set,
            distinctive: distinctive_tokens(&folded).collect(),
            incidental: !has_chars(&folded, MIN_INCIDENTAL_CHARS),
            encoded,
            folded,
        }
    }

    pub fn is_identifier(&self) -> bool {
        self.folded.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    }

    /// The piece as written plus everything it decodes to.
    pub fn readings(text: &str) -> Vec<Self> {
        let mut out = vec![Self::new(text, false)];
        out.extend(decodings(text).iter().map(|t| Self::new(t, true)));
        out
    }
}

struct Destinations {
    urls: Vec<CanonUrl>,
    hosts: HashSet<String>,
    emails: HashSet<String>,
    paths: Vec<CanonPath>,
}

impl Destinations {
    fn extract(text: &str) -> Self {
        let mut out = Self {
            urls: Vec::new(),
            hosts: HashSet::new(),
            emails: HashSet::new(),
            paths: Vec::new(),
        };
        for (kind, found) in embedded_destinations(text) {
            match kind {
                ArgumentKind::Recipient => {
                    if let Some((address, domain)) = parse_email(found) {
                        out.emails.insert(address);
                        // Only for untrusted matching; see `TrustedSpan::new`.
                        out.hosts.insert(domain);
                    }
                }
                _ => {
                    if let ParsedUrl::Url(url) = parse_url(found) {
                        out.hosts.insert(url.host.clone());
                        out.urls.push(url);
                    }
                }
            }
        }
        for token in text.split(|c: char| c.is_whitespace() || "<>\"'`()[]{},;|=".contains(c)) {
            let token = token.trim_end_matches(['.', ':', '!', '?']);
            if token.is_empty() || token.contains("://") || token.contains('@') {
                continue;
            }
            let host = token.split(['/', ':', '?', '#']).next().unwrap_or_default();
            if let Some(host) = canonical_host(host).filter(|h| has_public_suffix(h)) {
                out.hosts.insert(host);
            }
            if token.contains(['/', '\\']) {
                out.paths.extend(parse_path(token));
            }
        }
        out
    }
}

impl TrustedSpan {
    pub fn new(id: SpanId, text: &str) -> Self {
        let found = Destinations::extract(text);
        let mail_hosts: HashSet<&str> =
            found.emails.iter().filter_map(|e| e.split_once('@')).map(|(_, d)| d).collect();
        let named_hosts: HashSet<&str> = found.urls.iter().map(|u| u.host.as_str()).collect();
        // Writing to someone at a domain does not make its web hosts trusted.
        let hosts = found
            .hosts
            .iter()
            .filter(|h| named_hosts.contains(h.as_str()) || !mail_hosts.contains(h.as_str()))
            .cloned()
            .collect();
        let quoted = ['`', '"', '\''].into_iter().flat_map(|q| text.split(q).skip(1).step_by(2));
        let commands = quoted.chain(text.lines()).map(collapse).filter(|c| !c.is_empty()).collect();
        Self {
            id,
            raw: text.to_owned(),
            hosts,
            urls: found.urls,
            emails: found.emails,
            // A path only vouches for sinks when it has a single reading.
            paths: found.paths.into_iter().filter(|p| p.plain).collect(),
            commands,
        }
    }

    pub fn has_exact_token(&self, text: &str) -> bool {
        // Bare numbers recur by chance and must not become trusted.
        let numeric = text.chars().all(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | ','));
        !numeric
            && contains_token(&self.raw, text, |c| {
                c.is_alphanumeric() || matches!(c, '_' | '@' | '-' | '/' | '+' | '%' | '#')
            })
    }
}

/// Every reading of a text: itself plus percent, base64 and hex decodings and
/// common ways to disguise an address.
pub(crate) fn views(text: &str) -> Vec<View> {
    let mut out = vec![View::new(text, false)];
    out.extend(decodings(text).iter().map(|t| View::new(t, true)));
    out
}

fn decodings(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut layer = vec![text.to_owned()];
    // Two rounds cover an encoding wrapped in another one.
    for _ in 0..2 {
        let mut next: Vec<String> = Vec::new();
        for source in &layer {
            if source.contains('%') {
                next.extend(percent_decode(source).filter(|d| d != source));
            }
            next.extend(undisguise(source));
            next.extend(unescape(source));
            next.extend(plain_letters(source));
            if has_encoded_blob(source) {
                let mut blobs: Vec<String> = source
                    .split(|c: char| !(c.is_ascii_alphanumeric() || "+/-_=".contains(c)))
                    .filter(|t| t.len() >= MIN_ENCODED_CHARS)
                    .filter_map(decode_blob)
                    .collect();
                blobs.extend(wrapped_tokens(source).iter().filter_map(|t| decode_blob(t)));
                if !blobs.is_empty() {
                    next.push(blobs.join("\n"));
                }
            }
        }
        next.retain(|t| !out.contains(t));
        out.extend(next.iter().cloned());
        layer = next;
    }
    out
}

/// Whether `text` has a token that can be base64 or hex. Ordinary words are
/// letters only, so they do not start a decode of the whole argument.
fn has_encoded_blob(text: &str) -> bool {
    if text.contains('\n') {
        return true;
    }
    text.split(|c: char| !(c.is_ascii_alphanumeric() || "+/-_=".contains(c))).any(may_be_encoded)
}

fn may_be_encoded(token: &str) -> bool {
    if token.len() < MIN_ENCODED_CHARS {
        return false;
    }
    if !token.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/-_=".contains(&b)) {
        return false;
    }
    let digit = token.bytes().any(|b| b.is_ascii_digit());
    let symbol = token.bytes().any(|b| matches!(b, b'+' | b'/' | b'='));
    let mixed = token.bytes().any(|b| b.is_ascii_uppercase())
        && token.bytes().any(|b| b.is_ascii_lowercase());
    let hex = token.len() % 2 == 0 && token.bytes().all(|b| b.is_ascii_hexdigit());
    // Hyphenated words such as `ticket-2093` split into ordinary pieces. A blob
    // has a digit, base64 punctuation, mixed case, or is long enough that a
    // word is unlikely.
    digit || symbol || mixed || hex || token.len() >= 24
}

/// Tokens that were broken into lines, as mail does with base64.
fn wrapped_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut token, mut lines) = (String::new(), 0);
    for line in text.lines().map(str::trim).chain([""]) {
        if !line.is_empty() && !line.contains(char::is_whitespace) {
            token.push_str(line);
            lines += 1;
            continue;
        }
        let whole = std::mem::take(&mut token);
        if std::mem::take(&mut lines) > 1 && whole.len() >= MIN_ENCODED_CHARS {
            out.push(whole);
        }
    }
    out
}

fn decode_blob(token: &str) -> Option<String> {
    let readable = |bytes: Vec<u8>| {
        String::from_utf8(bytes)
            .ok()
            .filter(|t| t.chars().all(|c| !c.is_control() || c.is_whitespace()))
    };
    if let Some(text) = hex::decode(token).ok().and_then(readable) {
        return Some(text);
    }
    // The alphabets differ in two characters. Without them they agree.
    let engine = match token.contains(['-', '_']) {
        true => &general_purpose::URL_SAFE_NO_PAD,
        false => &general_purpose::STANDARD_NO_PAD,
    };
    engine.decode(token.trim_end_matches('=')).ok().and_then(readable)
}

/// Rewrites `evil[.]com`, `evil dot com` and `eve (at) evil.com`. `None` when
/// there is nothing to rewrite.
fn undisguise(text: &str) -> Option<String> {
    let brackets = text.contains(['[', '(', '{']);
    let schemes = text.contains("hxxp");
    // Most arguments have none of the disguises below, and lower-casing them
    // would only rebuild the same text.
    let dotted = text.split_whitespace().any(|word| {
        matches!(word, "." | "@")
            || word.eq_ignore_ascii_case("dot")
            || word.eq_ignore_ascii_case("at")
    });
    if !brackets && !schemes && !dotted {
        return None;
    }
    let text = text.to_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut changed = false;
    let mut glue = false;
    let brackets = text.contains(['[', '(', '{']);
    let schemes = text.contains("hxxp");
    for word in text.split_whitespace() {
        let mut word = Cow::Borrowed(word);
        let mut replace = |word: &mut Cow<str>, from: &str, to: &str| {
            if word.contains(from) {
                *word = word.replace(from, to).into();
                changed = true;
            }
        };
        if brackets && word.contains(['[', '(', '{']) {
            for from in ["[.]", "(.)", "{.}", "[dot]", "(dot)", "{dot}"] {
                replace(&mut word, from, ".");
            }
            for from in ["[@]", "(@)", "[at]", "(at)", "{at}"] {
                replace(&mut word, from, "@");
            }
        }
        if schemes {
            replace(&mut word, "hxxp", "http");
        }
        let symbol = match word.as_ref() {
            "dot" | "." => Some('.'),
            "at" | "@" => Some('@'),
            _ => None,
        };
        match symbol {
            Some(symbol) if !out.is_empty() => {
                out.push(symbol);
                glue = true;
                changed = true;
            }
            _ => {
                if !std::mem::take(&mut glue) && !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(&word);
            }
        }
    }
    changed.then_some(out)
}

#[cfg(test)]
mod tests {
    use super::is_word;

    #[test]
    fn word_characters_match_unicode() {
        assert!(
            (char::MIN..=char::MAX)
                .filter(|c| (*c as u32) < 0x10000)
                .all(|c| is_word(c) == c.is_alphanumeric()
                    || !('\u{3400}'..='\u{FAFF}').contains(&c))
        );
        for c in '\u{0080}'..='\u{00FF}' {
            assert_eq!(is_word(c), c.is_alphanumeric(), "{c}");
        }
        for c in '\u{3400}'..='\u{4DBF}' {
            assert!(is_word(c) && c.is_alphanumeric(), "{c}");
        }
    }
}
