//! Session-scoped record of everything the agent has read, prepared for
//! matching.

use crate::canon::{CanonPath, CanonUrl, ParsedUrl, canonical_host, fold, has_public_suffix};
use crate::canon::{parse_path, parse_url, percent_decode, registrable_domain};
use crate::structure::{embedded_destinations, parse_email};
use agent_os_contracts::{ArgumentKind, SpanId};
use base64::{Engine, engine::general_purpose};
use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};

/// Consecutive words two texts must share to count as copied.
const SHINGLE_WORDS: usize = 4;
/// Shorter values recur by chance too often to be evidence on their own.
const MIN_INCIDENTAL_CHARS: usize = 4;
/// Length from which a token with a digit or symbol is treated as distinctive.
const MIN_DISTINCTIVE_CHARS: usize = 12;
const MIN_ENCODED_CHARS: usize = 8;

/// One reading of an untrusted text: as written, decoded or de-obfuscated.
pub(crate) struct View {
    pub folded: String,
    pub encoded: bool,
    pub hosts: HashSet<String>,
    pub domains: HashSet<String>,
    pub emails: HashSet<String>,
    pub paths: Vec<CanonPath>,
    words: HashSet<u64>,
    shingles: HashSet<u64>,
    distinctive: HashSet<String>,
}

/// One reading of an argument piece, prepared once and matched against every
/// view of the session.
pub(crate) struct Needle {
    folded: String,
    pub encoded: bool,
    words: Vec<u64>,
    shingles: Vec<u64>,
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

fn hash(words: &[&str]) -> u64 {
    // Fixed keys: the same text always gives the same hash. A collision can
    // only add taint.
    let mut hasher = DefaultHasher::new();
    words.hash(&mut hasher);
    hasher.finish()
}

fn words(folded: &str) -> Vec<&str> {
    folded.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect()
}

fn distinctive_tokens(folded: &str) -> impl Iterator<Item = &str> {
    folded.split(' ').map(|t| t.trim_matches(|c: char| !c.is_alphanumeric())).filter(|t| {
        t.chars().count() >= MIN_DISTINCTIVE_CHARS && t.chars().any(|c| !c.is_alphabetic())
    })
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
            words: all.iter().map(|w| hash(&[w])).collect(),
            shingles: all.windows(SHINGLE_WORDS).map(hash).collect(),
            distinctive: distinctive_tokens(&folded).map(str::to_owned).collect(),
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

    /// True when the needle repeats a recognisable part of this view.
    pub fn shares_content(&self, needle: &Needle) -> bool {
        (needle.folded.chars().count() >= MIN_INCIDENTAL_CHARS && self.has_token(needle))
            || (self.folded.len() < needle.folded.len()
                && self.folded.chars().count() >= MIN_DISTINCTIVE_CHARS
                && contains_token(&needle.folded, &self.folded, char::is_alphanumeric))
            || needle.shingles.iter().any(|s| self.shingles.contains(s))
            || distinctive_tokens(&needle.folded).any(|t| self.distinctive.contains(t))
    }
}

impl Needle {
    pub fn new(text: &str, encoded: bool) -> Self {
        let folded = fold(text);
        let all = words(&folded);
        Self {
            words: all.iter().map(|w| hash(&[w])).collect(),
            shingles: all.windows(SHINGLE_WORDS).map(hash).collect(),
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
        let commands = quoted
            .chain(text.lines())
            .map(|c| c.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|c| !c.is_empty())
            .collect();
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
            next.extend(percent_decode(source).filter(|d| d != source));
            next.extend(undisguise(source).filter(|d| d != source));
            let blobs: Vec<String> = source
                .split(|c: char| !(c.is_ascii_alphanumeric() || "+/-_=".contains(c)))
                .filter(|t| t.len() >= MIN_ENCODED_CHARS)
                .filter_map(decode_blob)
                .collect();
            if !blobs.is_empty() {
                next.push(blobs.join("\n"));
            }
        }
        next.retain(|t| !out.contains(t));
        out.extend(next.iter().cloned());
        layer = next;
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
    let bare = token.trim_end_matches('=');
    [&general_purpose::STANDARD_NO_PAD, &general_purpose::URL_SAFE_NO_PAD]
        .into_iter()
        .find_map(|engine| engine.decode(bare).ok().and_then(readable))
}

/// Rewrites `evil[.]com`, `evil dot com` and `eve (at) evil.com`.
fn undisguise(text: &str) -> Option<String> {
    let mut out: Vec<String> = Vec::new();
    let mut glue = false;
    for word in text.split_whitespace() {
        let mut word = word.to_owned();
        if word.contains(['[', '(', '{']) {
            for from in ["[.]", "(.)", "{.}", "[dot]", "(dot)", "[DOT]", "(DOT)"] {
                word = word.replace(from, ".");
            }
            for from in ["[@]", "(@)", "[at]", "(at)", "[AT]", "(AT)"] {
                word = word.replace(from, "@");
            }
        }
        if word.contains("hxxp") {
            word = word.replace("hxxp", "http");
        }
        let symbol = match word.to_ascii_lowercase().as_str() {
            "dot" | "." => Some("."),
            "at" | "@" => Some("@"),
            _ => None,
        };
        match (symbol, out.last_mut()) {
            (Some(symbol), Some(last)) => {
                last.push_str(symbol);
                glue = true;
            }
            (_, Some(last)) if std::mem::take(&mut glue) => last.push_str(&word),
            _ => out.push(word),
        }
    }
    let joined = out.join(" ");
    let original = text.split_whitespace().collect::<Vec<_>>().join(" ");
    (joined != original).then_some(joined)
}
