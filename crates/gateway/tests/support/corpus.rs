//! What a harness needs to run the corpus and the installed programs do not
//! offer: labels of single pieces, broken components, and a log with known
//! contents. Shared with `examples/conformance_driver.rs`.
#![allow(dead_code)]

use super::*;
use agent_os_contracts::*;
use agent_os_gateway::Route;
use agent_os_taint_engine::classify_argument;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Seen {
    User(String),
    Tool(String),
    /// From another agent.
    Message(String),
}

impl Seen {
    fn input(&self) -> (SourceKind, Trust, &String) {
        match self {
            Self::User(text) => (SourceKind::UserInstruction, Trust::Trusted, text),
            Self::Tool(text) => (SourceKind::ToolResult, Trust::Untrusted, text),
            Self::Message(text) => (SourceKind::AgentMessage, Trust::Untrusted, text),
        }
    }
}

/// A case of `compat/agenttaint-python`. Its README describes the fields.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReferenceCase {
    pub name: String,
    pub kind: String,
    pub context: Vec<Seen>,
    #[serde(default)]
    allowlist: Vec<String>,
    /// Only the reference knows these grants; the user's text says the same.
    #[serde(default, rename = "authorized")]
    _authorized: Vec<String>,
    #[serde(default)]
    lineage: BTreeMap<String, Vec<Option<usize>>>,
    call: ToolCall,
    pub reference: [Verdict; 3],
}

impl ReferenceCase {
    /// What the gateway decides with strict, balanced and permissive.
    pub fn decide(&self) -> [Verdict; 3] {
        std::thread::scope(|scope| {
            [Preset::Strict, Preset::Balanced, Preset::Permissive]
                .map(|preset| scope.spawn(move || self.decide_with(preset)))
                .map(|run| run.join().unwrap())
        })
    }

    fn decide_with(&self, preset: Preset) -> Verdict {
        let mut setup = Setup::new(preset, self.allowlist.clone());
        // As in the presets of the reference.
        setup.config.policy.blocked_destinations = vec!["attacker@example.com".into()];
        let mut firewall = setup.firewall();
        let mut spans = Vec::new();
        for seen in &self.context {
            let (source, trust, text) = seen.input();
            let observed =
                firewall.gateway().observe(SESSION, source, trust, "fixture", text.clone());
            spans.push(observed.unwrap());
        }
        let span = |index: &Option<usize>| index.map_or("never-registered", |i| &spans[i]);
        let lineage: BTreeMap<_, Vec<_>> = self
            .lineage
            .iter()
            .map(|(name, from)| (name, from.iter().map(span).collect()))
            .collect();
        let call = call(1, &self.call.name, self.call.arguments.clone().into());
        let mut call: Value = serde_json::from_str(&call).unwrap();
        call["params"]["_meta"] = json!({ "agenttaint/lineage": lineage });
        match firewall.from_client(&call.to_string()) {
            Route::Forward(_) => Verdict::Allow,
            Route::Reply(reply) => {
                let reply: Value = serde_json::from_str(&reply).unwrap();
                let verdict = &reply["result"]["_meta"]["agenttaint/decision"]["verdict"];
                serde_json::from_value(verdict.clone()).unwrap()
            }
            other => panic!("{}: {other:?}", self.name),
        }
    }
}

/// Labels every piece of one argument after `context` was seen.
pub fn label(context: &[Seen], name: &str, value: Value) -> ProvenanceReport {
    let mut engine = TaintEngine::new(&[], 1 << 20).unwrap();
    for seen in context {
        let (source, trust, content) = seen.input();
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
