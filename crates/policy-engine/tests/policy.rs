#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_contracts::*;
use agent_os_policy_engine::{CedarPolicyEngine, PolicyConfig, PolicyLoadError, Preset};
use proptest::prelude::*;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

const PRESETS: [Preset; 3] = [Preset::Strict, Preset::Balanced, Preset::Permissive];

static ENGINES: LazyLock<Vec<CedarPolicyEngine>> = LazyLock::new(|| {
    PRESETS.map(|preset| engine(PolicyConfig { preset, ..PolicyConfig::default() })).into()
});

/// An operator policy that tries to allow everything.
static OPEN: LazyLock<CedarPolicyEngine> = LazyLock::new(|| {
    engine(PolicyConfig {
        preset: Preset::Permissive,
        extra_policies: r#"@id("open") permit (principal, action, resource);"#.into(),
        ..PolicyConfig::default()
    })
});

/// Loaded separately from `ENGINES` to show that decisions carry over.
static SECOND: LazyLock<CedarPolicyEngine> = LazyLock::new(|| engine(PolicyConfig::default()));

fn engine(config: PolicyConfig) -> CedarPolicyEngine {
    CedarPolicyEngine::new(config).unwrap()
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Origin {
    Trusted,
    Unknown,
    Tainted,
    /// Tainted, but a trusted source contains the same value.
    Both,
}

fn part(role: SpanRole, text: &str, critical: bool, origin: Origin) -> SubSpan {
    let tainted = matches!(origin, Origin::Tainted | Origin::Both);
    let trusted = matches!(origin, Origin::Trusted | Origin::Both);
    let ids = |present: bool, id: &str| {
        if present { BTreeSet::from([id.to_owned()]) } else { BTreeSet::new() }
    };
    SubSpan {
        span: ArgumentSpan { pointer: String::new(), role, text: text.into(), critical },
        label: match origin {
            Origin::Trusted => TaintLabel::Known,
            Origin::Unknown => TaintLabel::Unknown,
            Origin::Tainted | Origin::Both => TaintLabel::Inferred,
        },
        tainted,
        evidence: BTreeSet::new(),
        source_span_ids: ids(tainted, "s/mail"),
        trusted_span_ids: ids(trusted, "s/task"),
        confidence: 0,
    }
}

fn input(risk: RiskTier, kind: ArgumentKind, parts: Vec<SubSpan>) -> PolicyInput {
    PolicyInput {
        contract_version: ContractVersion::CURRENT,
        request: ActionRequest {
            contract_version: ContractVersion::CURRENT,
            agent_id: "agent".into(),
            session_id: "s".into(),
            operation: OperationKind::McpTool,
            target: "tool".into(),
            arguments: BTreeMap::from([("arg".into(), TypedArgument { kind, value: json!("v") })]),
            declared_lineage: BTreeMap::new(),
            observed_inputs: vec![],
        },
        risk,
        provenance: Some(ProvenanceReport {
            arguments: BTreeMap::from([("arg".into(), Provenance::from_sub_spans(parts))]),
            session_untrusted_seen: false,
        }),
        approval_validated: false,
        nonce: 0,
    }
}

fn domain(origin: Origin) -> Vec<SubSpan> {
    vec![part(SpanRole::RegistrableDomain, "corp.example", true, origin)]
}

fn outcomes(input: &PolicyInput) -> [Verdict; 3] {
    [0, 1, 2].map(|i| ENGINES[i].evaluate(input).verdict)
}

#[test]
fn presets_match_the_documented_table() {
    use {Origin::*, RiskTier::*, Verdict::*};
    //                       strict   balanced permissive
    let table = [
        (High, Trusted, [Confirm, Allow, Allow]),
        (High, Both, [Block, Allow, Allow]),
        (High, Unknown, [Block, Confirm, Confirm]),
        (High, Tainted, [Block, Block, Confirm]),
        (Medium, Trusted, [Allow, Allow, Allow]),
        (Medium, Both, [Block, Allow, Allow]),
        (Medium, Unknown, [Block, Confirm, Confirm]),
        (Medium, Tainted, [Block, Confirm, Confirm]),
    ];
    for (risk, origin, expected) in table {
        let case = input(risk, ArgumentKind::Url, domain(origin));
        assert_eq!(outcomes(&case), expected, "{risk:?} {origin:?}");
    }
    // A low-risk tool with a file argument.
    for (origin, expected) in [
        (Trusted, [Allow, Allow, Allow]),
        (Unknown, [Block, Confirm, Confirm]),
        (Tainted, [Block, Confirm, Confirm]),
    ] {
        let root = vec![part(SpanRole::PathRoot, "/srv", true, origin)];
        assert_eq!(outcomes(&input(Low, ArgumentKind::Path, root)), expected, "{origin:?}");
    }
}

#[test]
fn influenced_content_stops_an_otherwise_trusted_action() {
    let mut parts = domain(Origin::Trusted);
    parts.push(part(SpanRole::Text, "copied", false, Origin::Tainted));
    let case = input(RiskTier::High, ArgumentKind::Url, parts);
    assert_eq!(outcomes(&case), [Verdict::Block, Verdict::Block, Verdict::Confirm]);
    let decision = ENGINES[1].evaluate(&case);
    assert_eq!(decision.reason_code, "block-untrusted-influence");
    assert_eq!(decision.evidence.len(), 1);
    assert_eq!(decision.evidence[0].source_span_ids, BTreeSet::from(["s/mail".into()]));
}

#[test]
fn arguments_raise_the_tier_but_never_lower_it() {
    let reason = |case: &PolicyInput| ENGINES[1].evaluate(case).reason_code;
    let low = |parts| input(RiskTier::Low, ArgumentKind::Command, parts);
    let exe = part(SpanRole::Executable, "ls", true, Origin::Unknown);
    assert_eq!(reason(&low(vec![exe])), "confirm-unknown-high-risk");
    assert_eq!(reason(&low(domain(Origin::Unknown))), "confirm-medium-unknown-origin");
    let write = |parts| input(RiskTier::Medium, ArgumentKind::Path, parts);
    let etc = part(SpanRole::PathRoot, "/etc", true, Origin::Unknown);
    assert_eq!(reason(&write(vec![etc])), "confirm-unknown-high-risk");
    let ssh = [("/home", SpanRole::PathRoot), (".ssh", SpanRole::PathSegment)]
        .map(|(text, role)| part(role, text, role == SpanRole::PathRoot, Origin::Unknown));
    assert_eq!(reason(&write(ssh.into())), "confirm-unknown-high-risk");
}

#[test]
fn hard_blocks_win_over_trust_and_approval() {
    let config = PolicyConfig {
        preset: Preset::Permissive,
        denylist_tools: vec!["tool".into()],
        ..PolicyConfig::default()
    };
    let mut case = input(RiskTier::Low, ArgumentKind::Content, vec![]);
    case.approval_validated = true;
    assert_eq!(engine(config).evaluate(&case).reason_code, "denylisted-tool");

    let config =
        PolicyConfig { blocked_destinations: vec!["Corp.Example".into()], ..Default::default() };
    let mut case = input(RiskTier::High, ArgumentKind::Url, domain(Origin::Trusted));
    case.approval_validated = true;
    let decision = engine(config).evaluate(&case);
    assert_eq!(
        (decision.verdict, decision.reason_code.as_str()),
        (Verdict::Block, "blocked-destination")
    );

    let metadata =
        |origin| vec![part(SpanRole::RegistrableDomain, "169.254.169.254", true, origin)];
    let case = input(RiskTier::Medium, ArgumentKind::Url, metadata(Origin::Unknown));
    assert_eq!(ENGINES[2].evaluate(&case).reason_code, "internal-network-destination");
    let case = input(RiskTier::Medium, ArgumentKind::Url, metadata(Origin::Trusted));
    assert_eq!(ENGINES[2].evaluate(&case).verdict, Verdict::Allow);
}

#[test]
fn invariant_02_missing_state_is_never_allowed() {
    let mut unavailable = input(RiskTier::Low, ArgumentKind::Content, vec![]);
    unavailable.approval_validated = true;
    unavailable.provenance = None;
    let mut unlabelled = unavailable.clone();
    unlabelled.provenance =
        Some(ProvenanceReport { arguments: BTreeMap::new(), session_untrusted_seen: false });
    for case in [unavailable, unlabelled] {
        for engine in ENGINES.iter() {
            assert_eq!(engine.evaluate(&case).reason_code, "fail-closed-taint-unavailable");
        }
    }
    // A sensitive argument without any critical piece was not understood.
    let text = vec![part(SpanRole::Text, "x", false, Origin::Trusted)];
    let case = input(RiskTier::Low, ArgumentKind::Url, text);
    assert!(outcomes(&case).iter().all(|v| *v != Verdict::Allow));
}

#[test]
fn invariant_02_policies_that_do_not_load_are_an_error() {
    let load = |extra: &str| {
        CedarPolicyEngine::new(PolicyConfig { extra_policies: extra.into(), ..Default::default() })
            .err()
    };
    assert!(matches!(load("permit (principal"), Some(PolicyLoadError::Parse(_))));
    assert!(matches!(
        load("permit (principal, action, resource);"),
        Some(PolicyLoadError::MissingId(_))
    ));
    let duplicate = r#"@id("allow-low") permit (principal, action, resource);"#;
    assert!(matches!(load(duplicate), Some(PolicyLoadError::Invalid(_))));
    let typo = r#"@id("x") permit (principal, action, resource) when { context.teir == "LOW" };"#;
    assert!(matches!(load(typo), Some(PolicyLoadError::Invalid(_))));
    assert!(load("").is_none());
}

#[test]
fn invariant_02_evaluation_errors_block() {
    let overflow = r#"@id("overflow") permit (principal, action, resource)
        when { 9223372036854775807 + (if context.tier == "LOW" then 1 else 0) > 0 };"#;
    let engine = engine(PolicyConfig { extra_policies: overflow.into(), ..Default::default() });
    let decision = engine.evaluate(&input(RiskTier::Low, ArgumentKind::Content, vec![]));
    assert_eq!(decision.verdict, Verdict::Block);
    assert_eq!(decision.reason_code, "policy-evaluation-error");
}

#[test]
fn operator_policies_can_tighten_but_not_bypass_the_guard() {
    let extra = r#"
        @id("ops-allow-all") permit (principal, action, resource);
        @id("ops-freeze") forbid (principal, action, resource == Operation::"deploy");"#;
    let engine = engine(PolicyConfig { extra_policies: extra.into(), ..Default::default() });
    let mut case = input(RiskTier::High, ArgumentKind::Url, domain(Origin::Unknown));
    assert_eq!(engine.evaluate(&case).verdict, Verdict::Confirm);
    case.request.target = "deploy".into();
    let decision = engine.evaluate(&case);
    assert_eq!((decision.verdict, decision.reason_code.as_str()), (Verdict::Block, "ops-freeze"));
}

#[test]
fn declassification_is_recorded() {
    let case = input(RiskTier::High, ArgumentKind::Url, domain(Origin::Both));
    let decision = ENGINES[1].evaluate(&case);
    assert_eq!(decision.verdict, Verdict::Allow);
    assert_eq!(
        decision.matched_rules,
        ["allow-high-trusted-authority", "declassify-trusted-authority"]
    );
    assert_eq!(decision.evidence[0].trusted_span_ids, BTreeSet::from(["s/task".into()]));
}

#[test]
fn secrets_are_masked_in_evidence() {
    let parts = vec![
        part(SpanRole::Opaque, "DE89370400440532013000", true, Origin::Unknown),
        part(SpanRole::Opaque, "hunter2", true, Origin::Unknown),
        part(SpanRole::Userinfo, "bob:pw", true, Origin::Unknown),
    ];
    let decision = ENGINES[1].evaluate(&input(RiskTier::High, ArgumentKind::Opaque, parts));
    let shown: Vec<_> = decision.evidence.iter().map(|e| e.excerpt.as_str()).collect();
    assert_eq!(shown, ["…3000", "…", "[redacted]"]);
}

fn origin() -> impl Strategy<Value = Origin> {
    prop_oneof![
        Just(Origin::Trusted),
        Just(Origin::Unknown),
        Just(Origin::Tainted),
        Just(Origin::Both)
    ]
}

fn role() -> impl Strategy<Value = SpanRole> {
    use SpanRole::*;
    prop::sample::select(vec![
        Scheme,
        RegistrableDomain,
        Subdomain,
        PathSegment,
        QueryValue,
        Executable,
        Operand,
        RedirectFile,
        PathRoot,
        PathTraversal,
        Recipient,
        Opaque,
        Text,
        JsonKey,
        Ambiguous,
    ])
}

fn any_input() -> impl Strategy<Value = PolicyInput> {
    let risk = prop::sample::select(vec![RiskTier::Low, RiskTier::Medium, RiskTier::High]);
    let kind = prop::sample::select(vec![
        ArgumentKind::Url,
        ArgumentKind::Path,
        ArgumentKind::Command,
        ArgumentKind::Content,
    ]);
    let parts = prop::collection::vec((role(), any::<bool>(), origin()), 0..5);
    (risk, kind, parts, any::<bool>(), any::<u64>()).prop_map(|(risk, kind, parts, seen, nonce)| {
        let parts = parts.into_iter().map(|(role, critical, o)| part(role, "x", critical, o));
        let mut input = input(risk, kind, parts.collect());
        input.nonce = nonce;
        if let Some(report) = &mut input.provenance {
            report.session_untrusted_seen = seen;
        }
        input
    })
}

fn has_unverified_critical(input: &PolicyInput) -> bool {
    input.provenance.iter().flat_map(|p| p.arguments.values()).flat_map(|p| &p.sub_spans).any(|s| {
        s.span.critical
            && s.trusted_span_ids.is_empty()
            && (s.tainted || s.label != TaintLabel::Known)
    })
}

proptest! {
    #[test]
    fn invariant_05_unverified_critical_parts_are_never_allowed(input in any_input()) {
        if has_unverified_critical(&input) {
            for engine in ENGINES.iter().chain([&*OPEN]) {
                prop_assert_ne!(engine.evaluate(&input).verdict, Verdict::Allow);
            }
        }
    }

    #[test]
    fn invariant_12_decisions_are_deterministic(input in any_input()) {
        // A second engine and a serialised copy of the input: nothing but the
        // recorded input and the bundle may matter.
        let replayed: PolicyInput =
            serde_json::from_str(&serde_json::to_string(&input).unwrap()).unwrap();
        prop_assert_eq!(ENGINES[1].evaluate(&input), SECOND.evaluate(&replayed));
    }

    #[test]
    fn invariant_14_refusals_name_a_rule_and_evidence(input in any_input()) {
        for engine in ENGINES.iter() {
            let decision = engine.evaluate(&input);
            prop_assert!(!decision.reason_code.is_empty());
            if decision.verdict != Verdict::Allow {
                prop_assert!(!decision.matched_rules.is_empty());
                let critical = decision.evidence.iter().any(|e| e.critical);
                prop_assert!(critical || !has_unverified_critical(&input));
            }
        }
    }

    #[test]
    fn stricter_presets_never_release_more(input in any_input()) {
        let [strict, balanced, permissive] = outcomes(&input);
        prop_assert!(strict >= balanced && balanced >= permissive);
    }

    #[test]
    fn more_taint_never_releases_more(input in any_input(), index in any::<prop::sample::Index>()) {
        let mut worse = input.clone();
        let parts = &mut worse.provenance.as_mut().unwrap().arguments.get_mut("arg").unwrap().sub_spans;
        if parts.is_empty() {
            return Ok(());
        }
        let at = index.index(parts.len());
        parts[at] = part(parts[at].span.role, "x", parts[at].span.critical, Origin::Tainted);
        for engine in ENGINES.iter() {
            prop_assert!(engine.evaluate(&worse).verdict >= engine.evaluate(&input).verdict);
        }
    }
}
