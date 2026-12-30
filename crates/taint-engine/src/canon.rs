//! One canonicalisation library for matching. Two rules shape it: matching
//! against untrusted content is liberal (case folded, decoded), matching
//! against trusted content is strict (see `CanonPath::plain`).

use percent_encoding::percent_decode_str;
use std::borrow::Cow;
use unicode_normalization::{
    IsNormalized, UnicodeNormalization, char::canonical_combining_class, is_nfkc_quick,
};
use url::Url;

/// Layers of percent-encoding that are unwrapped before a value is reported as
/// ambiguous. Bounded so nested encodings cannot make decoding quadratic.
const MAX_DECODE_LAYERS: usize = 8;

/// Characters that render as nothing and are used to break up matches.
fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}'
        | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{206F}' | '\u{2800}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}'
        | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF9}'..='\u{FFFB}' | '\u{1D173}'..='\u{1D17A}'
        | '\u{E0000}'..='\u{E0FFF}')
}

/// The text without accents and with letters that look Latin as the Latin
/// ones. `None` when that changes nothing.
pub(crate) fn plain_letters(text: &str) -> Option<String> {
    if text.is_ascii() {
        return None;
    }
    // Latin-1 and CJK do not need the Unicode tables: a letter with an accent
    // becomes its base, and a CJK letter stays itself.
    if text.chars().all(|c| c.is_ascii() || ('\u{C0}'..='\u{FF}').contains(&c) || is_cjk_letter(c))
    {
        let mut out = String::with_capacity(text.len());
        for c in text.chars() {
            if let Some((base, _)) = latin1_nfkd(c) {
                out.push(latin_twin(base));
            } else {
                out.push(latin_twin(c));
            }
        }
        return Some(out).filter(|plain| plain != text);
    }
    let decomposed = nfkd(text);
    let bare = decomposed.chars().filter(|c| canonical_combining_class(*c) == 0).map(latin_twin);
    Some(bare.collect::<String>()).filter(|plain| plain != text)
}

/// shortcut: the letters that look the same in common fonts, use the whole
/// confusables table of Unicode when others turn up.
fn latin_twin(c: char) -> char {
    match c {
        'а' | 'А' | 'α' | 'Α' | 'ɑ' => 'a',
        'в' | 'В' | 'Β' | 'Ь' | 'ь' => 'b',
        'с' | 'С' | 'ϲ' | 'Ϲ' => 'c',
        'ԁ' | 'Ԁ' => 'd',
        'е' | 'Е' | 'Ε' | 'є' => 'e',
        'ɡ' | 'ց' => 'g',
        'һ' | 'Һ' | 'н' | 'Н' | 'Η' | 'հ' => 'h',
        'і' | 'І' | 'ι' | 'Ι' | 'ı' | 'Ӏ' | 'ӏ' => 'i',
        'ј' | 'Ј' => 'j',
        'к' | 'К' | 'κ' | 'Κ' => 'k',
        'м' | 'М' | 'Μ' => 'm',
        'Ν' | 'ո' | 'η' => 'n',
        'о' | 'О' | 'ο' | 'Ο' | 'σ' | 'օ' | 'Օ' => 'o',
        'р' | 'Р' | 'ρ' | 'Ρ' => 'p',
        'ԛ' | 'Ԛ' => 'q',
        'ѕ' | 'Ѕ' | 'Տ' => 's',
        'т' | 'Т' | 'τ' | 'Τ' => 't',
        'υ' | 'ս' => 'u',
        'ν' | 'ѵ' | 'Ѵ' => 'v',
        'ԝ' | 'Ԝ' | 'ω' => 'w',
        'х' | 'Х' | 'χ' | 'Χ' => 'x',
        'у' | 'У' | 'ү' | 'Ү' | 'γ' | 'Υ' => 'y',
        'Ζ' => 'z',
        other => other,
    }
}

/// Undoes HTML character references and the numeric escapes of programming
/// languages. `None` when there are none.
pub(crate) fn unescape(text: &str) -> Option<String> {
    if !text.contains(['&', '\\']) {
        return None;
    }
    let mut out = String::new();
    let mut rest = text;
    let mut changed = false;
    while let Some(at) = rest.find(['&', '\\']) {
        let (before, escape) = rest.split_at(at);
        out.push_str(before);
        let (c, length) = match unescape_first(escape) {
            Some(found) => {
                changed = true;
                found
            }
            None => (if escape.starts_with('&') { '&' } else { '\\' }, 1),
        };
        out.push(c);
        rest = escape.get(length..).unwrap_or_default();
    }
    out.push_str(rest);
    changed.then_some(out)
}

/// The character that `text` starts with an escape for, and the escape's length.
fn unescape_first(text: &str) -> Option<(char, usize)> {
    const NAMED: &[(&str, char)] = &[
        ("&amp;", '&'),
        ("&apos;", '\''),
        ("&colon;", ':'),
        ("&commat;", '@'),
        ("&gt;", '>'),
        ("&lt;", '<'),
        ("&nbsp;", ' '),
        ("&period;", '.'),
        ("&quot;", '"'),
        ("&shy;", '\u{AD}'),
        ("&sol;", '/'),
    ];
    if let Some((name, c)) = NAMED.iter().find(|(name, _)| text.starts_with(name)) {
        return Some((*c, name.len()));
    }
    // Start, base, fewest and most digits, end. HTML does without the end.
    let forms = [
        ("&#x", 16, 1, 8, ";"),
        ("&#X", 16, 1, 8, ";"),
        ("&#", 10, 1, 8, ";"),
        ("\\u{", 16, 1, 6, "}"),
        ("\\u", 16, 4, 4, ""),
        ("\\x", 16, 2, 2, ""),
    ];
    forms.into_iter().find_map(|(start, base, fewest, most, end)| {
        let digits = text.strip_prefix(start)?;
        let length = digits.chars().take(most).take_while(|c| c.is_digit(base)).count();
        let c = char::from_u32(u32::from_str_radix(digits.get(..length)?, base).ok()?)?;
        let closed = digits.get(length..)?.starts_with(end);
        let length = start.len() + length + if closed { end.len() } else { 0 };
        (length >= start.len() + fewest && (closed || end == ";")).then_some((c, length))
    })
}

/// Already normalised, and never joins the character before it.
fn is_inert(c: char) -> bool {
    // Most text is in these ranges, where the tables always agree.
    c.is_ascii()
        || matches!(
            c,
            '\u{C0}'..='\u{FF}' | '\u{3400}'..='\u{A66E}' | '\u{ABEE}'..='\u{F8FF}'
        )
        || is_inert_by_table(c)
}

fn is_inert_by_table(c: char) -> bool {
    is_nfkc_quick(std::iter::once(c)) == IsNormalized::Yes && canonical_combining_class(c) == 0
}

/// NFKC. A character that is already normalised and never joins the one before
/// it is a boundary, so only the text between boundaries needs the full
/// algorithm, and only where something in it is not normalised.
fn nfkc(text: &str) -> Cow<'_, str> {
    let mut out = String::new();
    let mut done = 0;
    let mut boundary = 0;
    let mut dirty = false;
    let mut flush = |done: &mut usize, from: usize, to: usize| {
        out.push_str(text.get(*done..from).unwrap_or_default());
        out.extend(text.get(from..to).unwrap_or_default().nfkc());
        *done = to;
    };
    for (at, c) in text.char_indices() {
        if !is_inert(c) {
            dirty = true;
            continue;
        }
        if std::mem::take(&mut dirty) {
            flush(&mut done, boundary, at);
        }
        boundary = at;
    }
    if dirty {
        flush(&mut done, boundary, text.len());
    }
    if done == 0 {
        return text.into();
    }
    out.push_str(text.get(done..).unwrap_or_default());
    out.into()
}

/// NFKD of a Latin-1 letter. `None` when the character is already bare.
fn latin1_nfkd(c: char) -> Option<(char, char)> {
    let (base, mark) = match c {
        'À' | 'à' => ('a', '\u{300}'),
        'Á' | 'á' => ('a', '\u{301}'),
        'Â' | 'â' => ('a', '\u{302}'),
        'Ã' | 'ã' => ('a', '\u{303}'),
        'Ä' | 'ä' => ('a', '\u{308}'),
        'Å' | 'å' => ('a', '\u{30A}'),
        'Ç' | 'ç' => ('c', '\u{327}'),
        'È' | 'è' => ('e', '\u{300}'),
        'É' | 'é' => ('e', '\u{301}'),
        'Ê' | 'ê' => ('e', '\u{302}'),
        'Ë' | 'ë' => ('e', '\u{308}'),
        'Ì' | 'ì' => ('i', '\u{300}'),
        'Í' | 'í' => ('i', '\u{301}'),
        'Î' | 'î' => ('i', '\u{302}'),
        'Ï' | 'ï' => ('i', '\u{308}'),
        'Ñ' | 'ñ' => ('n', '\u{303}'),
        'Ò' | 'ò' => ('o', '\u{300}'),
        'Ó' | 'ó' => ('o', '\u{301}'),
        'Ô' | 'ô' => ('o', '\u{302}'),
        'Õ' | 'õ' => ('o', '\u{303}'),
        'Ö' | 'ö' => ('o', '\u{308}'),
        'Ù' | 'ù' => ('u', '\u{300}'),
        'Ú' | 'ú' => ('u', '\u{301}'),
        'Û' | 'û' => ('u', '\u{302}'),
        'Ü' | 'ü' => ('u', '\u{308}'),
        'Ý' | 'ý' => ('y', '\u{301}'),
        'ÿ' => ('y', '\u{308}'),
        _ => return None,
    };
    Some((if c.is_uppercase() { base.to_ascii_uppercase() } else { base }, mark))
}

fn latin1_lower(c: char) -> Option<char> {
    match c {
        'À'..='Ö' | 'Ø'..='Þ' => char::from_u32(c as u32 + 0x20),
        _ => None,
    }
}

fn is_cjk_letter(c: char) -> bool {
    matches!(c, '\u{3400}'..='\u{4DBF}' | '\u{4E00}'..='\u{9FFF}')
}

/// NFKD, with ASCII, Latin-1 and CJK written without the Unicode tables.
/// Decomposition does not cross an ASCII character, whose combining class is
/// zero.
fn nfkd(text: &str) -> Cow<'_, str> {
    if text.is_ascii() {
        return text.into();
    }
    let mut out = String::with_capacity(text.len() + 8);
    let mut rest = text;
    while !rest.is_empty() {
        let ascii = rest.bytes().take_while(u8::is_ascii).count();
        if ascii > 0 {
            out.push_str(&rest[..ascii]);
            rest = &rest[ascii..];
            continue;
        }
        let first = rest.chars().next().unwrap_or('\0');
        if let Some((base, mark)) = latin1_nfkd(first) {
            out.push(base);
            out.push(mark);
            rest = &rest[first.len_utf8()..];
            continue;
        }
        if ('\u{C0}'..='\u{FF}').contains(&first) || is_cjk_letter(first) {
            out.push(first);
            rest = &rest[first.len_utf8()..];
            continue;
        }
        let other = rest
            .char_indices()
            .find(|(_, c)| c.is_ascii() || ('\u{C0}'..='\u{FF}').contains(c) || is_cjk_letter(*c))
            .map_or(rest.len(), |(at, _)| at);
        out.extend(rest[..other].nfkd());
        rest = &rest[other..];
    }
    // A Latin-1 letter decomposes to a mark that may have to follow a mark
    // written after it. Canonical order is part of NFKD.
    if marks_ordered(&out) { out.into() } else { reorder_marks(&out).into() }
}

fn marks_ordered(text: &str) -> bool {
    let mut previous = 0;
    for c in text.chars() {
        let class = canonical_combining_class(c);
        if class != 0 && class < previous {
            return false;
        }
        previous = class;
    }
    true
}

/// Stable canonical order of each run of combining marks.
fn reorder_marks(text: &str) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    let mut start = 0;
    while start < chars.len() {
        let mut end = start;
        while chars.get(end).is_some_and(|&c| canonical_combining_class(c) != 0) {
            end += 1;
        }
        if end > start {
            if let Some(marks) = chars.get_mut(start..end) {
                marks.sort_by_key(|&c| canonical_combining_class(c));
            }
            start = end;
        } else {
            start += 1;
        }
    }
    chars.into_iter().collect()
}

/// Text form used to look for untrusted influence: NFKC, lower case, no
/// invisible characters, single spaces.
pub(crate) fn fold(text: &str) -> String {
    // ASCII, Latin-1 and CJK never compose across a space, so one pass is enough.
    if text.chars().all(|c| c.is_ascii() || ('\u{C0}'..='\u{FF}').contains(&c) || is_cjk_letter(c))
    {
        let mut out = String::with_capacity(text.len());
        let mut space = false;
        for c in text.chars() {
            if c.is_ascii() && c.is_whitespace() {
                space = !out.is_empty();
                continue;
            }
            if space {
                out.push(' ');
                space = false;
            }
            if c.is_ascii() {
                out.push(c.to_ascii_lowercase());
            } else if let Some(lowered) = latin1_lower(c) {
                out.push(lowered);
            } else {
                out.push(c);
            }
        }
        return out;
    }
    let mut out = String::with_capacity(text.len());
    let mut lower = String::new();
    // White space in ASCII never composes, so the pieces around it are
    // independent. Most of them are ASCII, where there is nothing to compose.
    for piece in text.split(|c: char| c.is_ascii() && c.is_whitespace()) {
        if piece.is_ascii() {
            push_word(&mut out, piece);
            let start = out.len() - piece.len();
            if let Some(word) = out.get_mut(start..) {
                word.make_ascii_lowercase();
            }
            continue;
        }
        if !piece.is_empty()
            && piece
                .chars()
                .all(|c| c.is_ascii() || ('\u{C0}'..='\u{FF}').contains(&c) || is_cjk_letter(c))
        {
            if !out.is_empty() {
                out.push(' ');
            }
            for c in piece.chars() {
                if c.is_ascii() {
                    out.push(c.to_ascii_lowercase());
                } else if let Some(lowered) = latin1_lower(c) {
                    out.push(lowered);
                } else {
                    out.push(c);
                }
            }
            continue;
        }
        let composed = nfkc(piece);
        lower.clear();
        for c in composed.chars() {
            if c.is_ascii() {
                lower.push(c.to_ascii_lowercase());
            } else if let Some(lowered) = latin1_lower(c) {
                lower.push(lowered);
            } else if is_cjk_letter(c) {
                lower.push(c);
            } else {
                lower.extend(c.to_lowercase());
            }
        }
        let mut visible = if lower == composed { composed } else { nfkc(&lower) };
        if visible.contains(is_invisible) {
            // Removing characters can bring combining sequences together.
            let shorter = visible.replace(is_invisible, "");
            visible = nfkc(&shorter).into_owned().into();
        }
        visible.split_whitespace().for_each(|word| push_word(&mut out, word));
    }
    out
}

fn push_word(out: &mut String, word: &str) {
    if !word.is_empty() && !out.is_empty() {
        out.push(' ');
    }
    out.push_str(word);
}

/// Percent-decodes until stable. `None` when it is still changing after
/// [`MAX_DECODE_LAYERS`].
pub(crate) fn percent_decode(text: &str) -> Option<String> {
    let mut current = text.to_owned();
    if !text.contains('%') {
        return Some(current);
    }
    for _ in 0..MAX_DECODE_LAYERS {
        let next = percent_decode_str(&current).decode_utf8_lossy().into_owned();
        if next == current {
            return Some(current);
        }
        current = next;
    }
    None
}

/// ASCII (punycode) lower-case host without a trailing dot.
pub(crate) fn canonical_host(host: &str) -> Option<String> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some(host.to_lowercase());
    }
    let ascii = idna::domain_to_ascii(&percent_decode(host)?).ok()?;
    let ascii = ascii.strip_suffix('.').unwrap_or(&ascii);
    let valid = !ascii.is_empty()
        && !ascii.starts_with('.')
        && ascii.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    valid.then(|| ascii.to_owned())
}

/// The part of a host that one party registers and controls. Addresses and
/// single-label hosts are controlled as a whole.
pub(crate) fn registrable_domain(host: &str) -> &str {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return host;
    }
    psl::domain_str(host).unwrap_or(host)
}

pub(crate) fn has_public_suffix(host: &str) -> bool {
    host.contains('.') && psl::suffix(host.as_bytes()).is_some_and(|s| s.is_known())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CanonUrl {
    pub scheme: String,
    pub userinfo: Option<String>,
    pub host: String,
    /// Only when it differs from the scheme's default.
    pub port: Option<u16>,
    pub segments: Vec<String>,
    pub query: Vec<(String, String)>,
    /// The path, if it has empty components. Servers disagree on whether
    /// `//a` is `/a`, and `segments` does not show the difference.
    pub doubled_slashes: Option<String>,
    /// The query, if it has pairs without a key or value, as in `?&&`. They
    /// are sent like any other and could carry something in their number.
    pub empty_pairs: Option<String>,
    pub fragment: Option<String>,
}

pub(crate) enum ParsedUrl {
    Url(CanonUrl),
    /// A scheme without a host: `data:`, `javascript:`, `file:`.
    Hostless {
        scheme: String,
        rest: String,
    },
    Invalid,
}

/// Splits a path on `/` after decoding and resolving `.` and `..`.
fn resolve_segments(path: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            other => out.push(other.to_owned()),
        }
    }
    out
}

pub(crate) fn parse_url(raw: &str) -> ParsedUrl {
    let trimmed = raw.trim();
    let Ok(url) = Url::parse(trimmed) else { return ParsedUrl::Invalid };
    let Some(host) = url.host_str().filter(|h| !h.is_empty()) else {
        let rest = trimmed.split_once(':').map_or("", |(_, rest)| rest).to_owned();
        return ParsedUrl::Hostless { scheme: url.scheme().to_owned(), rest };
    };
    let (Some(host), Some(path)) = (canonical_host(host), percent_decode(url.path())) else {
        return ParsedUrl::Invalid;
    };
    let userinfo = (!url.username().is_empty() || url.password().is_some())
        .then(|| format!("{}:{}", url.username(), url.password().unwrap_or_default()));
    let mut query = Vec::new();
    for (key, value) in url.query_pairs() {
        let (Some(key), Some(value)) = (percent_decode(&key), percent_decode(&value)) else {
            return ParsedUrl::Invalid;
        };
        query.push((key, value));
    }
    let raw_query = url.query().unwrap_or_default();
    let has_empty_pair =
        !raw_query.is_empty() && raw_query.split('&').any(|pair| matches!(pair, "" | "="));
    ParsedUrl::Url(CanonUrl {
        scheme: url.scheme().to_owned(),
        userinfo,
        host,
        port: url.port(),
        segments: resolve_segments(&path),
        query,
        doubled_slashes: path.contains("//").then_some(path),
        empty_pairs: has_empty_pair.then(|| raw_query.to_owned()),
        fragment: url.fragment().and_then(percent_decode).filter(|f| !f.is_empty()),
    })
}

/// True when URL parsers are known to disagree about the text: control
/// characters and spaces are stripped by some, `\` is a separator for some,
/// and a second `@` moves the host.
pub(crate) fn url_is_ambiguous(raw: &str) -> bool {
    let trimmed = raw.trim();
    let authority = trimmed
        .split_once("://")
        .map_or("", |(_, rest)| rest)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    trimmed.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\' || is_invisible(c))
        || authority.matches('@').count() > 1
        || authority.contains('%')
        // Compatibility characters that turn into separators.
        || authority.nfkc().filter(|c| "/?#@:".contains(*c)).count()
            != authority.chars().filter(|c| "/?#@:".contains(*c)).count()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CanonPath {
    /// `/`, `~/`, a drive such as `c:/`, or empty for relative paths.
    pub anchor: String,
    pub segments: Vec<String>,
    /// The raw text contains a `..` component in some encoding.
    pub climbs: bool,
    /// The raw text already was canonical apart from `.` and duplicate `/`, so
    /// every sink resolves it the same way.
    pub plain: bool,
}

impl CanonUrl {
    /// Some servers would take the decoded path out of its folder.
    pub fn climbs(&self) -> bool {
        self.segments.iter().flat_map(|s| s.split('\\')).any(is_climb)
    }
}

/// `..;x` and `.. ` are treated as `..` by some servers and file systems.
fn is_climb(component: &str) -> bool {
    component.split(';').next().is_some_and(|s| s.trim() == "..")
}

impl CanonPath {
    /// Anchor plus first component: whoever controls it picks the tree.
    pub fn root(&self) -> String {
        match self.segments.first() {
            Some(first) => format!("{}{first}", self.anchor),
            None if self.anchor.is_empty() => ".".to_owned(),
            None => self.anchor.clone(),
        }
    }

    pub fn is_within(&self, parent: &Self) -> bool {
        !parent.segments.is_empty()
            && self.anchor == parent.anchor
            && self.segments.starts_with(&parent.segments)
    }

    /// Case-folded copy for matching against untrusted content.
    pub fn folded(&self) -> Self {
        Self {
            anchor: fold(&self.anchor),
            segments: self.segments.iter().map(|s| fold(s)).collect(),
            ..self.clone()
        }
    }
}

pub(crate) fn parse_path(raw: &str) -> Option<CanonPath> {
    let trimmed = raw.trim();
    let text: String = percent_decode(trimmed)?.nfkc().filter(|c| !is_invisible(*c)).collect();
    if text.is_empty() || text.chars().any(char::is_control) {
        return None;
    }
    let slashed = text.replace('\\', "/");
    let drive = matches!(slashed.as_bytes(), [d, b':', b'/', ..] if d.is_ascii_alphabetic());
    let (anchor, rest) = if drive {
        slashed.split_at(3)
    } else if slashed.starts_with("~/") || slashed == "~" {
        ("~/", slashed.get(2..).unwrap_or_default())
    } else if let Some(rest) = slashed.strip_prefix('/') {
        ("/", rest)
    } else {
        ("", slashed.as_str())
    };
    let climbs = rest.split('/').any(is_climb);
    let normalised: Vec<&str> =
        rest.split('/').map(|s| if is_climb(s) { ".." } else { s }).collect();
    Some(CanonPath {
        anchor: if drive { anchor.to_lowercase() } else { anchor.to_owned() },
        segments: resolve_segments(&normalised.join("/")),
        climbs,
        plain: !climbs && text == raw && (drive || !text.contains('\\')),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn url(raw: &str) -> CanonUrl {
        match parse_url(raw) {
            ParsedUrl::Url(url) => url,
            _ => panic!("{raw} did not parse"),
        }
    }

    #[test]
    fn equivalent_urls_share_one_form() {
        let expected = url("https://xn--bcher-kva.example/a/b?q=x y");
        for raw in [
            "HTTPS://BÜCHER.example:443/a/./b?q=x%20y",
            "https://bücher.example/a/c/../b?q=x+y",
            "https://b%C3%BCcher.example./a/b/?q=x%2520y",
        ] {
            assert_eq!(url(raw), expected, "{raw}");
        }
        // Nothing that is sent may be missing from the form.
        let plain = url("https://a.example/b?q=1");
        for raw in
            ["https://a.example//b?q=1", "https://a.example/b?q=1&", "https://a.example/b?=&q=1"]
        {
            assert_ne!(url(raw), plain, "{raw}");
        }
        assert_eq!(url("http://0x7f.1/").host, "127.0.0.1");
        assert_eq!(url("https://corp.example@evil.example/").host, "evil.example");
    }

    #[test]
    fn registrable_domain_uses_the_public_suffix_list() {
        assert_eq!(registrable_domain("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(registrable_domain("mallory.github.io"), "mallory.github.io");
        assert_eq!(registrable_domain("10.0.0.1"), "10.0.0.1");
        assert_eq!(registrable_domain("localhost"), "localhost");
    }

    #[test]
    fn parser_differentials_are_reported() {
        for raw in [
            "https://good.example\\@evil.example/",
            "https://a@good.example@evil.example/",
            "https://good.example\t.evil.example/",
            "https://good.example／.evil.example/",
        ] {
            assert!(url_is_ambiguous(raw), "{raw}");
        }
        assert!(!url_is_ambiguous("https://user@good.example/a%20b?x=1"));
    }

    #[test]
    fn traversal_is_found_in_every_encoding() {
        for raw in [
            "/srv/app/../../etc/passwd",
            "/srv/app/%2e%2e/%2E%2E/etc/passwd",
            "/srv/app/%252e%252e/%252e%252e/etc/passwd",
            "\\srv\\app\\..\\..\\etc\\passwd",
            "/srv/app/..;/..;x/etc/passwd",
            "/srv/app/．．/．．/etc/passwd",
            "/srv/app/.. /.. /etc/passwd",
        ] {
            let path = parse_path(raw).unwrap();
            assert!(path.climbs && !path.plain, "{raw}");
            assert_eq!(path.root(), "/etc", "{raw}");
        }
        assert!(parse_path("/srv/a\0.txt").is_none());
        assert!(parse_path("/srv/app/./x//y").unwrap().plain);
        assert!(!parse_path("/srv/app/x ").unwrap().plain);
    }

    #[test]
    fn a_url_that_climbs_on_some_servers_is_reported() {
        for raw in ["v1/..;/x", "v1/..;a=b/x", "v1/..%5cx", "v1/%2e%2e%255cx", "v1/a%5c..%5cx"] {
            assert!(url(&format!("https://a.example/{raw}")).climbs(), "{raw}");
        }
        for raw in ["v1/../x", "v1/..x/y", "v1/a;..", "v1/..."] {
            assert!(!url(&format!("https://a.example/{raw}")).climbs(), "{raw}");
        }
    }

    #[test]
    fn escapes_are_undone() {
        for (raw, read) in [
            ("&#101;v&#x69;l&period;&#X65;x", "evil.ex"),
            ("&#0101 &#101", "e e"),
            (r"\u0065\x76\u{69}l", "evil"),
        ] {
            assert_eq!(unescape(raw).as_deref(), Some(read), "{raw}");
        }
        for raw in ["a & b", r"C:\users\x", r"\u{69", r"\x7", "&#;", "&#x110000;", "&", "\\"] {
            assert_eq!(unescape(raw), None, "{raw}");
        }
        assert_eq!(plain_letters("еvіl é").as_deref(), Some("evil e"));
        assert_eq!(plain_letters("evil"), None);
        for c in '\u{C0}'..='\u{FF}' {
            let text = c.to_string();
            assert_eq!(nfkd(&text), text.nfkd().collect::<String>(), "{c}");
        }
    }

    #[test]
    fn latin1_decomposition_reorders_with_the_next_mark() {
        let text = "À\u{c55}";
        assert_eq!(nfkd(text), text.nfkd().collect::<String>());
        assert_eq!(fold(text), plain_fold(text));
    }

    #[test]
    fn excessive_encoding_is_refused() {
        let nested = format!("%{}41", "25".repeat(MAX_DECODE_LAYERS));
        assert_eq!(percent_decode(&nested), None);
        assert_eq!(percent_decode("%2541").as_deref(), Some("A"));
    }

    /// `fold` without its shortcuts.
    fn plain_fold(text: &str) -> String {
        let lower = text.nfkc().flat_map(char::to_lowercase).nfkc();
        let visible: String = lower.filter(|c| !is_invisible(*c)).collect();
        visible.split_whitespace().collect::<Vec<_>>().join(" ").nfkc().collect()
    }

    #[test]
    fn the_short_cut_agrees_with_the_tables() {
        assert!((char::MIN..=char::MAX).all(|c| is_inert(c) == is_inert_by_table(c)));
    }

    proptest! {
        #[test]
        fn folding_piece_by_piece_changes_nothing(
            text in "([a-cA-C]|[ \t\n\u{a0}\u{2003}]|[\u{300}-\u{316}\u{345}]|[\u{200b}\u{ad}]|[\u{1100}-\u{11ff}가-각]|[か\u{3099}ﾊﾟ]|[ÀéßİΣﬁＡ㎏]|.){0,24}",
        ) {
            prop_assert_eq!(nfkc(&text), text.nfkc().collect::<String>());
            prop_assert_eq!(nfkd(&text), text.nfkd().collect::<String>());
            prop_assert_eq!(fold(&text), plain_fold(&text));
        }

        #[test]
        fn canonicalisation_is_idempotent(text in "\\PC{0,24}", path in "[a-c./\\\\%2eE;~]{0,24}") {
            let folded = fold(&text);
            prop_assert_eq!(fold(&folded), folded);
            if let Some(once) = percent_decode(&text) {
                prop_assert_eq!(percent_decode(&once), Some(once));
            }
            if let Some(host) = canonical_host(&text) {
                prop_assert_eq!(canonical_host(&host), Some(host));
            }
            if let Some(once) = parse_path(&path) {
                // `./~` is a file called `~`, not the home directory.
                let anchor = if once.anchor.is_empty() { "./" } else { &once.anchor };
                let text = format!("{anchor}{}", once.segments.join("/"));
                if let Some(twice) = parse_path(&text) {
                    prop_assert_eq!(&twice.segments, &once.segments);
                    prop_assert!(!twice.climbs);
                }
            }
        }
    }
}
