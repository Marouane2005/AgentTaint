use crate::{
    ActionRequest, AuditEvent, EventKind, ObservedInput, PolicyDecision, PolicyInput,
    ProvenanceReport, SpanId,
};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TaintError {
    /// The registry can no longer account for everything the session read.
    #[error("provenance registry is incomplete: {0}")]
    RegistryIncomplete(String),
    #[error("input too large to analyse: {0}")]
    TooLarge(String),
}

/// Tracks untrusted content and labels the arguments of an action.
pub trait TaintAnalyzer: Send {
    fn observe(&mut self, input: &ObservedInput) -> Result<SpanId, TaintError>;
    fn analyze(&self, request: &ActionRequest) -> Result<ProvenanceReport, TaintError>;
}

/// Optional similarity plugin. Its evidence is corroborating only: for
/// structured arguments it never establishes an origin by itself.
pub trait SemanticScorer: Send {
    /// Similarity from 0 to 100.
    fn similarity(&self, argument: &str, source: &str) -> u8;
}

/// Turns a [`PolicyInput`] into a decision. Must be deterministic and must
/// return a block, not panic or allow, when evaluation fails.
pub trait PolicyEngine: Send {
    fn evaluate(&self, input: &PolicyInput) -> PolicyDecision;
    /// Digest of the loaded policy bundle.
    fn policy_digest(&self) -> &str;
}

#[derive(Debug, thiserror::Error)]
#[error("audit append failed: {0}")]
pub struct AuditError(pub String);

/// Append-only event store. `append` returns only once the event is durable.
pub trait AuditSink: Send {
    fn append(
        &mut self,
        session_id: &str,
        kind: EventKind,
        payload: &Value,
        decision_id: Option<&str>,
        timestamp_ms: u64,
    ) -> Result<AuditEvent, AuditError>;
    /// Sequence number the next event will get.
    fn next_sequence(&self) -> u64;
}
