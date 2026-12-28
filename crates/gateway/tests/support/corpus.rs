//! What a harness needs to run the corpus and the installed programs do not
//! offer: labels of single pieces, broken components, and a log with known
//! contents. Shared with `examples/conformance_driver.rs`.
#![allow(dead_code)]

use super::*;
use agent_os_contracts::*;
use agent_os_taint_engine::classify_argument;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::path::Path;

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Seen {
    User(String),
    Tool(String),
}

/// Labels every piece of one argument after `context` was seen.
pub fn label(context: &[Seen], name: &str, value: Value) -> ProvenanceReport {
    let mut engine = TaintEngine::new(&[], 1 << 20).unwrap();
    for seen in context {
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
            content: content.clone(),
        };
        engine.observe(&input).unwrap();
    }
    let mut request = mail("");
    let kind = classify_argument(name, &value);
    request.arguments = [(name.to_owned(), TypedArgument { kind, value })].into();
    engine.analyze(&request).unwrap()
}

/// Reads `value` as a contract and writes it again.
pub fn encode_again(contract: &str, value: Value) -> Result<Value, String> {
    fn again<T: DeserializeOwned + Serialize>(value: Value) -> Result<Value, String> {
        let read: T = serde_json::from_value(value).map_err(|e| e.to_string())?;
        serde_json::to_value(read).map_err(|e| e.to_string())
    }
    match contract {
        "ActionRequest" => again::<ActionRequest>(value),
        "AgentMessage" => again::<AgentMessage>(value),
        "ApprovalClaims" => again::<ApprovalClaims>(value),
        "AuditEvent" => again::<AuditEvent>(value),
        "CapabilityClaims" => again::<CapabilityClaims>(value),
        "DecisionRecord" => again::<DecisionRecord>(value),
        "ObservedInput" => again::<ObservedInput>(value),
        "PolicyDecision" => again::<PolicyDecision>(value),
        "PolicyInput" => again::<PolicyInput>(value),
        "Provenance" => again::<Provenance>(value),
        "SandboxSpec" => again::<SandboxSpec>(value),
        "Seal" => again::<agent_os_audit_log::Seal>(value),
        other => Err(format!("unknown contract {other}")),
    }
}

/// Ten events with a checkpoint every four.
pub fn write_log(path: &Path, key: SigningKey) {
    let mut log = AuditLog::open(path, key, 4, 0, |_| {}).unwrap();
    for time in 0..10 {
        let payload = json!({"verdict": "BLOCK", "n": time});
        log.append(SESSION, EventKind::Decision, &payload, Some("d"), time).unwrap();
    }
}

/// A gateway with one broken component.
pub fn faulty(fault: &str, setup: &Setup) -> Gateway {
    if fault == "lost-provenance" {
        // The session read something before a restart.
        see_tool(&mut Gateway::open(&setup.config).unwrap(), "read before the restart");
        Gateway::open(&setup.config).unwrap()
    } else {
        let mut parts = setup.components(&Arc::new(AtomicU64::new(0)));
        match fault {
            "taint-error" => parts.taint = Box::new(Broken("error")),
            "taint-panic" => parts.taint = Box::new(Broken("panic")),
            "policy-panic" => parts.policy = Box::new(Broken("panic")),
            "policy-other-action" => parts.policy = Box::new(Broken("other")),
            "slow-decision" => parts.decision_timeout = Duration::ZERO,
            "audit-failure" => parts.audit = Box::new(Broken("disk")),
            other => panic!("unknown fault {other}"),
        }
        Gateway::new(parts)
    }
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
