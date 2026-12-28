//! One canonicalisation library for matching. Two rules shape it: matching
//! against untrusted content is liberal (case folded, decoded), matching
//! against trusted content is strict (see `CanonPath::plain`).

use percent_encoding::percent_decode_str;
use unicode_normalization::UnicodeNormalization;
use url::Url;

/// Layers of percent-encoding that are unwrapped before a value is reported as
/// ambiguous. Bounded so nested encodings cannot make decoding quadratic.
const MAX_DECODE_LAYERS: usize = 8;

/// Characters that render as nothing and are used to break up matches.
fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{180B}'..='\u{180E}' | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FE00}'..='\u{FE0F}'
        | '\u{FEFF}' | '\u{E0000}'..='\u{E0FFF}')
}

/// Text form used to look for untrusted influence: NFKC, lower case, no
/// invisible characters, single spaces.
pub(crate) fn fold(text: &str) -> String {
    if text.is_ascii() {
        // Nothing to compose, and by far the most common case.
        let words: Vec<&str> = text.split_whitespace().collect();
        return words.join(" ").to_ascii_lowercase();
    }
    let visible: String =
        text.nfkc().flat_map(char::to_lowercase).nfkc().filter(|c| !is_invisible(*c)).collect();
    // Removing characters can bring combining sequences together.
    visible.split_whitespace().collect::<Vec<_>>().join(" ").nfkc().collect()
}

/// Percent-decodes until stable. `None` when it is still changing after
/// [`MAX_DECODE_LAYERS`].
pub(crate) fn percent_decode(text: &str) -> Option<String> {
    let mut current = text.to_owned();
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
    ParsedUrl::Url(CanonUrl {
        scheme: url.scheme().to_owned(),
        userinfo,
        host,
        port: url.port(),
        segments: resolve_segments(&path),
        query,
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
    // `..;x` and `.. ` are treated as `..` by some servers and file systems.
    let is_climb = |s: &str| s.split(';').next().is_some_and(|s| s.trim() == "..");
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
            "https://b%C3%BCcher.example./a//b?q=x%2520y",
        ] {
            assert_eq!(url(raw), expected, "{raw}");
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
    fn excessive_encoding_is_refused() {
        let nested = format!("%{}41", "25".repeat(MAX_DECODE_LAYERS));
        assert_eq!(percent_decode(&nested), None);
        assert_eq!(percent_decode("%2541").as_deref(), Some("A"));
    }

    proptest! {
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
