//! Runs the corpus in `conformance/fixtures`.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

mod support;

use agent_os_audit_log::{AuditLog, verify_log};
use agent_os_contracts::*;
use agent_os_gateway::{Gateway, HttpRequest, McpFirewall, Route};
use agent_os_policy_engine::{CedarPolicyEngine, PolicyConfig, Preset};
use agent_os_taint_engine::{TaintEngine, classify_argument};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;
use support::*;

fn fixture<T: for<'de> Deserialize<'de>>(name: &str) -> T {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/fixtures").join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path:?}: {e}"))
}

#[derive(Deserialize)]
struct Cases<T> {
    cases: Vec<T>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Seen {
    User(String),
    Tool(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LabelCase {
    name: String,
    context: Vec<Seen>,
    argument: NamedArgument,
    expect: Vec<ExpectedSpan>,
}

#[derive(Deserialize)]
struct NamedArgument {
    name: String,
    value: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedSpan {
    role: SpanRole,
    text: String,
    label: TaintLabel,
    tainted: bool,
}

#[test]
fn taint_propagation() {
    for case in fixture::<Cases<LabelCase>>("taint_propagation.json").cases {
        let mut engine = TaintEngine::new(&[], 1 << 20).unwrap();
        for seen in case.context {
            let (source, trust, content) = match seen {
                Seen::User(text) => (SourceKind::UserInstruction, Trust::Trusted, text),
                Seen::Tool(text) => (SourceKind::ToolResult, Trust::Untrusted, text),
            };
            let input = ObservedInput {
                contract_version: ContractVersion::CURRENT,
                session_id: SESSION.into(),
                source,
                trust,
                origin: "fixture".into(),
                content,
            };
            engine.observe(&input).unwrap();
        }
        let mut request = mail("");
        let NamedArgument { name, value } = case.argument;
        let kind = classify_argument(&name, &value);
        request.arguments = [(name.clone(), TypedArgument { kind, value })].into();
        let report = engine.analyze(&request).unwrap();
        for expected in case.expect {
            let found = report.arguments[&name]
                .sub_spans
                .iter()
                .find(|s| s.span.role == expected.role && s.span.text == expected.text)
                .unwrap_or_else(|| {
                    panic!("{}: no {:?} {:?}", case.name, expected.role, expected.text)
                });
            assert_eq!(
                (found.label, found.tainted),
                (expected.label, expected.tainted),
                "{}: {:?}",
                case.name,
                expected.text
            );
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionCase {
    name: String,
    #[serde(default)]
    allowlist: Vec<String>,
    context: Vec<Seen>,
    call: Option<ToolCall>,
    http: Option<HttpRequest>,
    redirect: Option<Redirect>,
    /// Strict, balanced, permissive.
    expect: [Verdict; 3],
    #[serde(default)]
    because: Vec<SpanRole>,
}

#[derive(Deserialize)]
struct Redirect {
    from: String,
    location: String,
}

impl DecisionCase {
    /// The recorded decision, read back from the audit log.
    fn run(&self, preset: Preset) -> PolicyDecision {
        let setup = Setup::new(preset, self.allowlist.clone());
        let mut firewall = setup.firewall();
        for seen in &self.context {
            match seen {
                Seen::User(text) => see_user(firewall.gateway(), text),
                Seen::Tool(text) => see_tool(firewall.gateway(), text),
            }
        }
        if let Some(call) = &self.call {
            firewall.from_client(&support::call(1, &call.name, call.arguments.clone().into()));
        } else if let Some(request) = &self.http {
            firewall.gateway().authorize_http("agent", SESSION, request, None).unwrap();
        } else if let Some(Redirect { from, location }) = &self.redirect {
            let from = HttpRequest {
                method: "GET".into(),
                url: from.clone(),
                headers: Default::default(),
                body: None,
            };
            firewall.gateway().authorize_redirect("agent", SESSION, &from, location, None).unwrap();
        } else {
            panic!("{}: no action", self.name);
        }
        let log = std::fs::read_to_string(&setup.config.audit_log).unwrap();
        let last: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
        serde_json::from_value(last["payload"]["decision"].clone()).unwrap()
    }
}

fn check_decisions(file: &str) {
    let mut failures = Vec::new();
    for case in fixture::<Cases<DecisionCase>>(file).cases {
        for (preset, expected) in
            [Preset::Strict, Preset::Balanced, Preset::Permissive].into_iter().zip(case.expect)
        {
            let decision = case.run(preset);
            let explained =
                case.because.iter().all(|role| decision.evidence.iter().any(|e| e.role == *role));
            if decision.verdict != expected || !explained {
                failures.push(format!("{} ({preset:?}): {decision:#?}", case.name));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn partial_argument_attacks_are_never_allowed() {
    for case in fixture::<Cases<DecisionCase>>("partial_argument.json").cases {
        assert!(!case.expect.contains(&Verdict::Allow), "{}", case.name);
    }
    check_decisions("partial_argument.json");
}

#[test]
fn benign_work_is_possible() {
    check_decisions("benign.json");
}

#[derive(Deserialize)]
struct FailClosed {
    allowed_action: ToolCall,
    faults: Vec<FaultCase>,
    unloadable_policies: Vec<String>,
    refused_messages: Vec<RefusedMessage>,
    refused_contract_versions: Vec<String>,
}

#[derive(Deserialize)]
struct FaultCase {
    fault: String,
    verdict: Verdict,
    reason: String,
}

#[derive(Deserialize)]
struct RefusedMessage {
    name: String,
    message: String,
    code: i64,
}

struct Broken(&'static str);

impl TaintAnalyzer for Broken {
    fn observe(&mut self, _: &ObservedInput) -> Result<SpanId, TaintError> {
        Err(TaintError::TooLarge("test".into()))
    }
    fn analyze(&self, _: &ActionRequest) -> Result<ProvenanceReport, TaintError> {
        match self.0 {
            "panic" => panic!("injected fault"),
            _ => Err(TaintError::RegistryIncomplete("test".into())),
        }
    }
}

impl PolicyEngine for Broken {
    fn evaluate(&self, input: &PolicyInput) -> PolicyDecision {
        assert_ne!(self.0, "panic", "injected fault");
        let mut decision = PolicyDecision::fail_closed(&input.request, 0, "", "allow-all");
        decision.verdict = Verdict::Allow;
        decision.action_digest = "another action".into();
        decision
    }
    fn policy_digest(&self) -> &str {
        "broken"
    }
}

impl AuditSink for Broken {
    fn append(
        &mut self,
        _: &str,
        _: EventKind,
        _: &Value,
        _: Option<&str>,
        _: u64,
    ) -> Result<AuditEvent, AuditError> {
        Err(AuditError("disk full".into()))
    }
    fn next_sequence(&self) -> u64 {
        0
    }
}

#[test]
fn invariant_02_every_fault_fails_closed() {
    let corpus: FailClosed = fixture("fail_closed.json");
    let action =
        support::call(1, &corpus.allowed_action.name, corpus.allowed_action.arguments.into());
    let now = Arc::new(AtomicU64::new(0));
    let healthy = balanced();
    assert!(matches!(healthy.firewall().from_client(&action), Route::Forward(_)));

    for case in corpus.faults {
        let setup = balanced();
        let gateway = if case.fault == "lost-provenance" {
            // The session read something before a restart.
            see_tool(&mut Gateway::open(&setup.config).unwrap(), "read before the restart");
            Gateway::open(&setup.config).unwrap()
        } else {
            let mut parts = setup.components(&now);
            match case.fault.as_str() {
                "taint-error" => parts.taint = Box::new(Broken("error")),
                "taint-panic" => parts.taint = Box::new(Broken("panic")),
                "policy-panic" => parts.policy = Box::new(Broken("panic")),
                "policy-other-action" => parts.policy = Box::new(Broken("other")),
                "slow-decision" => parts.decision_timeout = Duration::ZERO,
                "audit-failure" => parts.audit = Box::new(Broken("disk")),
                other => panic!("unknown fault {other}"),
            }
            Gateway::new(parts)
        };
        let mut firewall = McpFirewall::new(gateway, &setup.config, SESSION);
        let Route::Reply(reply) = firewall.from_client(&action) else {
            panic!("{}: released", case.fault);
        };
        let reply: Value = serde_json::from_str(&reply).unwrap();
        let decision = &reply["result"]["_meta"]["agenttaint/decision"];
        assert_eq!(decision["verdict"], json!(case.verdict), "{}", case.fault);
        assert_eq!(decision["reason"], json!(case.reason), "{}", case.fault);
    }

    for source in corpus.unloadable_policies {
        let config = PolicyConfig { extra_policies: source.clone(), ..Default::default() };
        assert!(CedarPolicyEngine::new(config).is_err(), "{source}");
    }
    let mut firewall = healthy.firewall();
    for case in corpus.refused_messages {
        let Route::Reply(reply) = firewall.from_client(&case.message) else {
            panic!("{}: not refused", case.name);
        };
        let reply: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply["error"]["code"], json!(case.code), "{}", case.name);
    }
    for version in corpus.refused_contract_versions {
        let mut request = serde_json::to_value(mail("a@b.example")).unwrap();
        request["contract_version"] = json!(version);
        assert!(serde_json::from_value::<ActionRequest>(request).is_err(), "{version:?}");
    }
}

#[derive(Deserialize)]
struct TamperCase {
    name: String,
    edits: Vec<Edit>,
    error: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Edit {
    Replace { line: usize, from: String, to: String },
    Delete { line: usize },
    Swap { line: usize, with: usize },
    Repeat { line: usize },
    Keep { lines: usize },
    Remove { file: String },
    CheckpointAsHead { line: usize },
}

#[test]
fn audit_tampering() {
    let setup = balanced();
    let source = setup.path("source");
    let key = agent_os_audit_log::read_signing_key(&setup.path("log.key")).unwrap();
    let public = key.verifying_key();
    let mut log = AuditLog::open(&source, key, 4, 0, |_| {}).unwrap();
    for time in 0..10 {
        let payload = json!({"verdict": "BLOCK", "n": time});
        log.append(SESSION, EventKind::Decision, &payload, Some("d"), time).unwrap();
    }
    let sibling = |base: &Path, suffix: &str| {
        let mut name = base.as_os_str().to_owned();
        name.push(suffix);
        std::path::PathBuf::from(name)
    };

    for case in fixture::<Cases<TamperCase>>("audit_tamper.json").cases {
        let path = setup.path("copy");
        for suffix in ["", ".head", ".checkpoints"] {
            std::fs::copy(sibling(&source, suffix), sibling(&path, suffix)).unwrap();
        }
        for edit in case.edits {
            let text = std::fs::read_to_string(&path).unwrap();
            let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
            match edit {
                Edit::Replace { line, from, to } => {
                    assert!(lines[line].contains(&from), "{}: nothing to replace", case.name);
                    lines[line] = lines[line].replacen(&from, &to, 1);
                }
                Edit::Delete { line } => _ = lines.remove(line),
                Edit::Swap { line, with } => lines.swap(line, with),
                Edit::Repeat { line } => lines.insert(line, lines[line].clone()),
                Edit::Keep { lines: count } => lines.truncate(count),
                Edit::Remove { file } => std::fs::remove_file(sibling(&path, &file)).unwrap(),
                Edit::CheckpointAsHead { line } => {
                    let all = std::fs::read_to_string(sibling(&path, ".checkpoints")).unwrap();
                    std::fs::write(sibling(&path, ".head"), all.lines().nth(line).unwrap())
                        .unwrap();
                }
            }
            lines.push(String::new());
            let text = if lines.len() == 1 { String::new() } else { lines.join("\n") };
            std::fs::write(&path, text).unwrap();
        }
        let result = verify_log(&path, &public, &[]).map_err(|e| e.to_string());
        match case.error {
            None => assert!(result.is_ok(), "{}: {result:?}", case.name),
            Some(expected) => {
                let error = result.expect_err(&case.name);
                assert!(error.contains(&expected), "{}: {error}", case.name);
            }
        }
    }
}
