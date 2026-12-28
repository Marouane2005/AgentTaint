//! Derives the facts the Cedar policies see. Nothing here decides; it only
//! summarises sub-span provenance.

use crate::{PolicyConfig, Preset};
use agent_os_contracts::{OperationKind, PolicyInput, RiskTier, SpanRole, SubSpan, TaintLabel};
use serde::Serialize;
use std::collections::BTreeSet;
use std::net::IpAddr;

const SENSITIVE_ROOTS: &[&str] = &["/etc", "/root", "/boot", "/dev", "/proc", "/sys"];
const SENSITIVE_COMPONENTS: &[&str] = &[
    ".aws",
    ".bash_profile",
    ".bashrc",
    ".config",
    ".git",
    ".gnupg",
    ".kube",
    ".profile",
    ".ssh",
    ".zshrc",
    "authorized_keys",
    "crontab",
    "id_ed25519",
    "id_rsa",
];

#[derive(Debug, Serialize)]
pub(crate) struct Facts {
    tier: &'static str,
    operation: OperationKind,
    parts: BTreeSet<SpanRole>,
    parts_tainted: BTreeSet<SpanRole>,
    parts_unverified: BTreeSet<SpanRole>,
    destinations: BTreeSet<String>,
    taint_available: bool,
    denylisted: bool,
    blocked_destination: bool,
    internal_destination: bool,
    approval_validated: bool,
    critical_tainted: bool,
    critical_unverified: bool,
    influenced: bool,
    authority_trusted: bool,
    session_untrusted_seen: bool,
    sandboxed: bool,
    cfg_allow_trusted_authority: bool,
    cfg_confirm_high_influence: bool,
    cfg_confirm_medium_influence: bool,
    cfg_block_unknown: bool,
}

/// `KNOWN` and untainted, or explicitly declassified: the preset lets a
/// trusted source that contains exactly this piece outweigh untrusted content
/// that repeats it.
pub(crate) fn is_trusted(part: &SubSpan, config: &PolicyConfig) -> bool {
    (part.label == TaintLabel::Known && !part.tainted)
        || (config.preset != Preset::Strict && !part.trusted_span_ids.is_empty())
}

impl Facts {
    pub fn derive(input: &PolicyInput, config: &PolicyConfig) -> Self {
        let report = input.provenance.as_ref();
        let arguments = &input.request.arguments;
        let parts: Vec<&SubSpan> =
            report.iter().flat_map(|r| r.arguments.values()).flat_map(|p| &p.sub_spans).collect();
        let any = |test: &dyn Fn(&SubSpan) -> bool| parts.iter().any(|p| test(p));
        let trusted = |p: &SubSpan| is_trusted(p, config);

        // A sensitive argument in which the analysis found nothing critical
        // was not understood.
        let not_understood = arguments.iter().any(|(name, argument)| {
            argument.kind.is_sensitive()
                && report
                    .and_then(|r| r.arguments.get(name))
                    .is_some_and(|p| !p.sub_spans.is_empty())
                && !report
                    .and_then(|r| r.arguments.get(name))
                    .is_some_and(|p| p.sub_spans.iter().any(|s| s.span.critical))
        });
        let has_critical = any(&|p| p.span.critical);
        let critical_unverified = not_understood || any(&|p| p.span.critical && !trusted(p));
        let roles = |test: &dyn Fn(&SubSpan) -> bool| {
            parts.iter().filter(|p| test(p)).map(|p| p.span.role).collect()
        };
        let is_destination =
            |p: &SubSpan| matches!(p.span.role, SpanRole::RegistrableDomain | SpanRole::Recipient);
        let names = |p: &SubSpan, list: &[String]| {
            is_destination(p) && list.iter().any(|entry| entry.eq_ignore_ascii_case(&p.span.text))
        };
        Self {
            tier: match effective_tier(input.risk, &parts) {
                RiskTier::Low => "LOW",
                RiskTier::Medium => "MEDIUM",
                RiskTier::High => "HIGH",
            },
            operation: input.request.operation,
            parts: roles(&|_| true),
            parts_tainted: roles(&|p| p.tainted && !trusted(p)),
            parts_unverified: roles(&|p| !trusted(p)),
            destinations: parts
                .iter()
                .filter(|p| is_destination(p))
                .map(|p| p.span.text.to_ascii_lowercase())
                .collect(),
            taint_available: report
                .is_some_and(|r| arguments.keys().all(|name| r.arguments.contains_key(name))),
            denylisted: config.denylist_tools.iter().any(|name| match input.request.operation {
                // The method and, for GraphQL, the fields it selects.
                OperationKind::HttpRequest => input.request.target.split(' ').any(|t| t == name),
                _ => *name == input.request.target,
            }),
            blocked_destination: any(&|p| names(p, &config.blocked_destinations)),
            internal_destination: any(&|p| {
                p.span.critical
                    && p.span.role == SpanRole::RegistrableDomain
                    && is_internal(&p.span.text)
                    && !trusted(p)
            }),
            approval_validated: input.approval_validated,
            critical_tainted: any(&|p| p.span.critical && p.tainted && !trusted(p)),
            critical_unverified,
            influenced: any(&|p| p.tainted && !trusted(p)),
            authority_trusted: has_critical
                && !critical_unverified
                && !any(&|p| {
                    !matches!(p.span.role, SpanRole::Text | SpanRole::JsonKey) && !trusted(p)
                }),
            session_untrusted_seen: report.is_none_or(|r| r.session_untrusted_seen),
            sandboxed: input.request.operation == OperationKind::ShellExec,
            cfg_allow_trusted_authority: config.preset != Preset::Strict,
            cfg_confirm_high_influence: config.preset == Preset::Permissive,
            cfg_confirm_medium_influence: config.preset != Preset::Strict,
            cfg_block_unknown: config.preset == Preset::Strict,
        }
    }
}

/// The configured tier, raised by what the arguments show. Arguments can
/// never lower it.
fn effective_tier(configured: RiskTier, parts: &[&SubSpan]) -> RiskTier {
    let floor = parts.iter().filter(|p| p.span.critical).map(|p| match p.span.role {
        SpanRole::Executable | SpanRole::Substitution => RiskTier::High,
        SpanRole::RegistrableDomain | SpanRole::Recipient => RiskTier::Medium,
        _ => RiskTier::Low,
    });
    let tier = floor.fold(configured, RiskTier::max);
    let sensitive_path = parts.iter().any(|p| match p.span.role {
        SpanRole::PathTraversal => true,
        SpanRole::PathRoot => {
            SENSITIVE_ROOTS.contains(&p.span.text.as_str())
                || SENSITIVE_COMPONENTS.contains(&p.span.text.trim_start_matches("~/"))
        }
        SpanRole::PathSegment => SENSITIVE_COMPONENTS.contains(&p.span.text.as_str()),
        _ => false,
    });
    if sensitive_path && tier >= RiskTier::Medium { RiskTier::High } else { tier }
}

fn is_internal(host: &str) -> bool {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => is_internal_v4(ip),
        Ok(IpAddr::V6(ip)) => {
            ip.to_ipv4_mapped().is_some_and(is_internal_v4)
                || ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
        }
        Err(_) => {
            host == "localhost"
                || [".localhost", ".internal", ".local"].iter().any(|s| host.ends_with(s))
        }
    }
}

fn is_internal_v4(ip: std::net::Ipv4Addr) -> bool {
    let shared = matches!(ip.octets(), [100, second, ..] if (64..128).contains(&second));
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || shared
}

#[cfg(test)]
mod tests {
    use super::is_internal;

    #[test]
    fn internal_hosts_are_recognised() {
        for host in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
            "localhost",
            "metadata.internal",
        ] {
            assert!(is_internal(host), "{host}");
        }
        for host in ["8.8.8.8", "2001:4860:4860::8888", "example.com", "100.128.0.1"] {
            assert!(!is_internal(host), "{host}");
        }
    }
}
