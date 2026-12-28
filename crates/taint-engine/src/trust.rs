//! What a trusted source vouches for. Matching here is exact by design: a
//! trusted value covers the same value, not a similar one.

use crate::canon::{CanonPath, CanonUrl, ParsedUrl, parse_path, parse_url, registrable_domain};
use crate::registry::TrustedSpan;
use crate::structure::{Form, Leaf, parse_email};
use agent_os_contracts::SpanRole;

/// An operator-configured value or scope.
#[derive(Debug)]
pub(crate) enum AllowRule {
    /// `*@corp.example`
    EmailDomain(String),
    Email(String),
    /// `https://api.example/v1/`
    UrlPrefix(CanonUrl),
    Url(CanonUrl),
    /// `/workspace/`
    PathPrefix(CanonPath),
    Path(CanonPath),
    /// Any other exact value: account, host, executable, whole command.
    Exact(String),
}

/// How firmly a piece is vouched for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Cover {
    None,
    /// Inside a permitted scope. Good enough for a value of unknown origin,
    /// never for one that untrusted content influenced.
    Scoped,
    /// The source contains exactly this piece.
    Exact,
}

impl AllowRule {
    pub fn parse(entry: &str) -> Option<Self> {
        let entry = entry.trim();
        if entry.is_empty() {
            return None;
        }
        let is_prefix = entry.ends_with('/');
        if let Some(domain) = entry.strip_prefix("*@") {
            let (_, domain) = parse_email(&format!("x@{domain}"))?;
            return Some(Self::EmailDomain(domain));
        }
        if entry.contains("://") {
            let ParsedUrl::Url(url) = parse_url(entry) else { return None };
            let bare = url.userinfo.is_none() && url.query.is_empty() && url.fragment.is_none();
            return match is_prefix {
                true => bare.then_some(Self::UrlPrefix(url)),
                false => Some(Self::Url(url)),
            };
        }
        if let Some((address, _)) = parse_email(entry) {
            return Some(Self::Email(address));
        }
        if entry.contains('/') && !entry.contains(' ') {
            let path = parse_path(entry).filter(|p| p.plain && !p.segments.is_empty())?;
            return Some(if is_prefix { Self::PathPrefix(path) } else { Self::Path(path) });
        }
        // A stray wildcard would otherwise be taken literally and never match.
        (!entry.contains('*')).then(|| Self::Exact(entry.to_owned()))
    }

    fn covers_whole(&self, form: &Form) -> bool {
        match (self, form) {
            (Self::Url(own), Form::Url(url)) => own == url,
            (Self::Path(own), Form::Path(path)) => path.plain && own == path,
            (Self::Email(own), Form::Email { address, .. }) => own == address,
            (Self::Exact(own), Form::Command(text) | Form::Opaque(text)) => own == text,
            _ => false,
        }
    }
}

/// Reads one source against one leaf.
pub(crate) enum Voucher<'a> {
    Text(&'a TrustedSpan),
    Rule(&'a AllowRule),
}

impl Voucher<'_> {
    /// The source contains the entire value, so everything inside it is
    /// covered too.
    pub fn covers_whole(&self, leaf: &Leaf) -> bool {
        if leaf.spans.iter().any(|s| s.role == SpanRole::Ambiguous) {
            return false;
        }
        match self {
            Self::Rule(rule) => rule.covers_whole(&leaf.form),
            Self::Text(text) => match &leaf.form {
                Form::Url(url) => text.urls.contains(url),
                Form::Path(path) => path.plain && text.paths.contains(path),
                Form::Command(command) => text.commands.contains(command),
                Form::Email { address, .. } => text.emails.contains(address),
                Form::Opaque(value) => text.has_exact_token(value),
                Form::Text | Form::Unparsed => false,
            },
        }
    }

    /// Coverage of the span at `index` when the whole value is not covered.
    pub fn covers_part(&self, leaf: &Leaf, index: usize) -> Cover {
        let Some(span) = leaf.spans.get(index) else { return Cover::None };
        let exact = |covered: bool| if covered { Cover::Exact } else { Cover::None };
        // Position among the path components of the leaf.
        let segment = leaf.spans.iter().take(index).filter(|s| s.role == span.role).count();
        match (&leaf.form, self) {
            (Form::Url(url), Self::Rule(AllowRule::UrlPrefix(prefix))) => {
                if !same_origin(url, prefix) || !url.segments.starts_with(&prefix.segments) {
                    return Cover::None;
                }
                match span.role {
                    SpanRole::Scheme
                    | SpanRole::RegistrableDomain
                    | SpanRole::Subdomain
                    | SpanRole::Port => Cover::Exact,
                    // Some servers would read it as a path outside the prefix.
                    SpanRole::PathSegment if span.text.contains("//") => Cover::None,
                    SpanRole::PathSegment if segment < prefix.segments.len() => Cover::Exact,
                    SpanRole::PathSegment
                    | SpanRole::QueryKey
                    | SpanRole::QueryValue
                    | SpanRole::Fragment => Cover::Scoped,
                    _ => Cover::None,
                }
            }
            (Form::Url(url), Self::Rule(AllowRule::Exact(host))) => {
                exact(host_covers(host, &url.host, span.role))
            }
            (Form::Url(url), Self::Text(text)) => exact(match span.role {
                SpanRole::RegistrableDomain | SpanRole::Subdomain => {
                    text.hosts.iter().any(|h| host_covers(h, &url.host, span.role))
                }
                SpanRole::Scheme => {
                    text.urls.iter().any(|t| t.host == url.host && t.scheme == url.scheme)
                }
                SpanRole::Port => {
                    text.urls.iter().any(|t| t.host == url.host && t.port == url.port)
                }
                SpanRole::PathSegment => text.urls.iter().any(|t| {
                    same_origin(t, url)
                        && t.segments == url.segments
                        && t.doubled_slashes == url.doubled_slashes
                }),
                _ => false,
            }),
            (Form::Path(path), Self::Rule(AllowRule::PathPrefix(prefix))) => match span.role {
                _ if !path.is_within(prefix) => Cover::None,
                SpanRole::PathRoot => Cover::Exact,
                // The first component is the root, so segment 0 is component 1.
                SpanRole::PathSegment if segment + 1 < prefix.segments.len() => Cover::Exact,
                SpanRole::PathSegment => Cover::Scoped,
                _ => Cover::None,
            },
            (Form::Path(path), Self::Text(text)) => exact(text.paths.iter().any(|parent| {
                path.is_within(parent)
                    && match span.role {
                        SpanRole::PathRoot => true,
                        SpanRole::PathSegment => segment + 1 < parent.segments.len(),
                        _ => false,
                    }
            })),
            (Form::Email { domain, .. }, Self::Rule(AllowRule::EmailDomain(own)))
                if own == domain =>
            {
                match span.role {
                    SpanRole::RegistrableDomain | SpanRole::Subdomain => Cover::Exact,
                    _ => Cover::Scoped,
                }
            }
            (Form::Command(_), Self::Rule(AllowRule::Exact(name))) => {
                exact(span.role == SpanRole::Executable && *name == span.text)
            }
            _ => Cover::None,
        }
    }
}

fn same_origin(a: &CanonUrl, b: &CanonUrl) -> bool {
    a.scheme == b.scheme && a.host == b.host && a.port == b.port
}

fn host_covers(trusted: &str, host: &str, role: SpanRole) -> bool {
    match role {
        SpanRole::RegistrableDomain => registrable_domain(trusted) == registrable_domain(host),
        SpanRole::Subdomain => trusted == host,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_entries_that_could_never_match_are_refused() {
        for bad in [
            "",
            "*",
            "*@",
            "*.corp.example",
            "https://",
            "https://a.example/?x=1/",
            "/",
            "/a/../b/",
        ] {
            assert!(AllowRule::parse(bad).is_none(), "{bad:?} was accepted");
        }
        assert!(matches!(AllowRule::parse("*@corp.example"), Some(AllowRule::EmailDomain(_))));
        assert!(matches!(AllowRule::parse("https://a.example/v1/"), Some(AllowRule::UrlPrefix(_))));
        assert!(matches!(AllowRule::parse("/workspace/"), Some(AllowRule::PathPrefix(_))));
        assert!(matches!(AllowRule::parse("git"), Some(AllowRule::Exact(_))));
    }
}
