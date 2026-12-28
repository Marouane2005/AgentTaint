//! A gateway that writes no files.

use agent_os_audit_log::{ApprovalLedger, SigningKey};
use agent_os_contracts::*;
use agent_os_gateway::{Components, Gateway};
use agent_os_policy_engine::{CedarPolicyEngine, PolicyConfig};
use agent_os_taint_engine::TaintEngine;
use serde_json::Value;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

/// Loading the policies takes much longer than one input.
static POLICY: LazyLock<Mutex<CedarPolicyEngine>> =
    LazyLock::new(|| Mutex::new(CedarPolicyEngine::new(PolicyConfig::default()).unwrap()));

struct Shared(String);

impl PolicyEngine for Shared {
    fn evaluate(&self, input: &PolicyInput) -> PolicyDecision {
        POLICY.lock().unwrap().evaluate(input)
    }
    fn policy_digest(&self) -> &str {
        &self.0
    }
}

/// Counts the events and keeps none.
struct Counter(Arc<AtomicU64>);

impl AuditSink for Counter {
    fn append(
        &mut self,
        session_id: &str,
        kind: EventKind,
        _payload: &Value,
        decision_id: Option<&str>,
        timestamp_ms: u64,
    ) -> Result<AuditEvent, AuditError> {
        Ok(AuditEvent {
            contract_version: ContractVersion::CURRENT,
            sequence: self.0.fetch_add(1, Ordering::SeqCst),
            session_id: session_id.into(),
            kind,
            payload_hash: String::new(),
            previous_hash: String::new(),
            timestamp_ms,
            decision_id: decision_id.map(str::to_owned),
        })
    }
    fn next_sequence(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

pub fn gateway() -> (Gateway, Arc<AtomicU64>) {
    let events = Arc::new(AtomicU64::new(0));
    let digest = POLICY.lock().unwrap().policy_digest().to_owned();
    let gateway = Gateway::new(Components {
        taint: Box::new(TaintEngine::new(&[], 1 << 20).unwrap()),
        policy: Box::new(Shared(digest)),
        audit: Box::new(Counter(Arc::clone(&events))),
        approvals: ApprovalLedger::new(SigningKey::from_bytes(&[7; 32]).verifying_key()),
        clock: Box::new(|| 1),
        decision_timeout: Duration::from_secs(60),
    });
    (gateway, events)
}
