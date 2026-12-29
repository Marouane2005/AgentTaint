//! Derives the facts the Cedar policies see. Nothing here decides; it only
//! summarises sub-span provenance.

use crate::{PolicyConfig, Preset};
use agent_os_contracts::{
    ArgumentKind, OperationKind, PolicyInput, RiskTier, SpanRole, SubSpan, TaintLabel,
};
use serde::Serialize;
use std::collections::BTreeSet;
use std::net::IpAddr;

/// The target of everything the gateway itself carries out in its sandbox.
pub const WORKSPACE: &str = "workspace";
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
    ports: BTreeSet<String>,
    paths: BTreeSet<String>,
    programs: BTreeSet<String>,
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
        let Named { ports, paths, programs } = Named::by(input);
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
            ports,
            paths,
            programs,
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
            // Others who report a command may run it anywhere.
            sandboxed: input.request.operation == OperationKind::ShellExec
                && input.request.target == WORKSPACE,
            cfg_allow_trusted_authority: config.preset != Preset::Strict,
            cfg_confirm_high_influence: config.preset == Preset::Permissive,
            cfg_confirm_medium_influence: config.preset != Preset::Strict,
            cfg_block_unknown: config.preset == Preset::Strict,
        }
    }
}

/// What an action names: ports also where they are implied, and paths with every
/// folder they lie in.
#[derive(Default)]
struct Named {
    ports: BTreeSet<String>,
    paths: BTreeSet<String>,
    programs: BTreeSet<String>,
}

impl Named {
    fn by(input: &PolicyInput) -> Self {
        let mut named = Self::default();
        let opens =
            matches!(input.request.operation, OperationKind::FileOpen | OperationKind::FileWrite);
        for (name, provenance) in input.provenance.iter().flat_map(|r| &r.arguments) {
            let argument = input.request.arguments.get(name);
            match argument.filter(|a| opens && a.kind == ArgumentKind::Path) {
                // The file that is opened has this name, byte for byte. A tool
                // may decode a path first, and the sub-spans show it decoded.
                Some(argument) => {
                    if let Some(path) = argument.value.as_str().and_then(normal) {
                        named.path(&path);
                    }
                }
                None => named.parts(&provenance.sub_spans),
            }
        }
        named
    }

    /// The parts of one argument, in the order they were written.
    fn parts(&mut self, parts: &[SubSpan]) {
        // The path whose next step may follow, and the port of a URL that does
        // not name one.
        let (mut path, mut implied): (Option<String>, Option<&str>) = (None, None);
        for SubSpan { span, .. } in parts {
            let text = span.text.as_str();
            match span.role {
                SpanRole::PathSegment => {
                    path = path.and_then(|folder| normal(&format!("{folder}/{text}")));
                    continue;
                }
                // Another reading of the path that it stands in.
                SpanRole::PathTraversal | SpanRole::Ambiguous => continue,
                _ => path.take().iter().for_each(|whole| self.path(whole)),
            }
            match span.role {
                SpanRole::PathRoot => path = normal(text),
                SpanRole::Executable => {
                    let whole = normal(text);
                    whole.iter().for_each(|whole| self.path(whole));
                    self.programs.insert(whole.unwrap_or_else(|| text.to_owned()));
                }
                SpanRole::Port => {
                    implied = None;
                    self.ports.insert(text.to_owned());
                }
                SpanRole::Scheme => {
                    self.ports.extend(implied.take().map(str::to_owned));
                    implied = match text {
                        "http" | "ws" => Some("80"),
                        "https" | "wss" => Some("443"),
                        "ftp" => Some("21"),
                        _ => None,
                    };
                }
                _ => {}
            }
        }
        path.iter().for_each(|whole| self.path(whole));
        self.ports.extend(implied.map(str::to_owned));
    }

    fn path(&mut self, path: &str) {
        let above = std::path::Path::new(path).ancestors();
        self.paths.extend(above.filter_map(|p| p.to_str()).map(str::to_owned));
    }
}

/// A full path without `.`, `..` and needless slashes. There is none for any
/// other text.
fn normal(path: &str) -> Option<String> {
    let mut steps = Vec::new();
    for step in path.strip_prefix('/')?.split('/') {
        match step {
            "" | "." => {}
            ".." => drop(steps.pop()),
            step => steps.push(step),
        }
    }
    Some(format!("/{}", steps.join("/")))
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
    use super::{Named, is_internal};
    use agent_os_contracts::*;
    use std::collections::{BTreeMap, BTreeSet};

    fn named(operation: OperationKind, kind: ArgumentKind, value: &str, parts: &str) -> Named {
        // `role=text role=text`
        let parts = parts.split(' ').filter_map(|part| part.split_once('='));
        let parts = parts.map(|(role, text)| SubSpan {
            span: ArgumentSpan {
                pointer: String::new(),
                role: serde_json::from_value(role.into()).unwrap(),
                text: text.into(),
                critical: false,
            },
            label: TaintLabel::Known,
            tainted: false,
            evidence: BTreeSet::new(),
            source_span_ids: BTreeSet::new(),
            trusted_span_ids: BTreeSet::new(),
            confidence: 0,
        });
        let argument = TypedArgument { kind, value: value.into() };
        let provenance = Provenance::from_sub_spans(parts.collect());
        Named::by(&PolicyInput {
            contract_version: ContractVersion::CURRENT,
            request: ActionRequest {
                contract_version: ContractVersion::CURRENT,
                agent_id: "a".into(),
                session_id: "s".into(),
                operation,
                target: "t".into(),
                arguments: BTreeMap::from([("x".into(), argument)]),
                declared_lineage: BTreeMap::new(),
                observed_inputs: vec![],
            },
            risk: RiskTier::Low,
            provenance: Some(ProvenanceReport {
                arguments: BTreeMap::from([("x".into(), provenance)]),
                session_untrusted_seen: false,
            }),
            approval_validated: false,
            nonce: 0,
        })
    }

    #[test]
    fn what_an_action_names_is_put_together_from_its_parts() {
        use {ArgumentKind::*, OperationKind::*};
        let command = "executable=/usr//bin/./curl executable=git flag=-o path_root=/srv \
                       path_segment=a path_segment=b path_root=src path_segment=c \
                       scheme=https registrable_domain=x.example path_segment=d \
                       scheme=http registrable_domain=y.example port=8080 scheme=http \
                       registrable_domain=z.example";
        let all = named(ShellExec, Command, "", command);
        let sorted = |set: &BTreeSet<String>| set.iter().cloned().collect::<Vec<_>>().join(" ");
        assert_eq!(sorted(&all.ports), "443 80 8080");
        assert_eq!(sorted(&all.programs), "/usr/bin/curl git");
        assert_eq!(sorted(&all.paths), "/ /srv /srv/a /srv/a/b /usr /usr/bin /usr/bin/curl");

        // A tool may decode the path. The gateway opens it as it is.
        let parts = "path_root=/a path_traversal=/a%2fb/../c path_segment=c";
        let decoded = named(McpTool, Path, "/a%2fb/../c", parts);
        assert_eq!(sorted(&decoded.paths), "/ /a /a/c");
        assert_eq!(sorted(&named(FileOpen, Path, "/a%2fb/c", parts).paths), "/ /a%2fb /a%2fb/c");
        assert_eq!(sorted(&named(FileOpen, Path, "c", parts).paths), "");
    }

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
