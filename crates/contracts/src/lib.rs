//! Versioned contracts shared by every Agent OS crate.
//!
//! Implementation crates depend on this crate and never on each other. Every
//! message that crosses a boundary carries a [`ContractVersion`]; decoding one
//! with an unknown major version fails, so a receiver fails closed.

mod action;
mod approval;
mod capability;
mod decision;
mod digest;
mod event;
mod provenance;
mod sandbox;
mod traits;
mod version;

/// What a policy can ask about an action, as a Cedar schema.
pub const POLICY_SCHEMA: &str = include_str!("../policy/agenttaint.cedarschema");

pub use action::{ActionRequest, ArgumentKind, OperationKind, RiskTier, ToolCall, TypedArgument};
pub use approval::ApprovalClaims;
pub use capability::{
    AttenuationError, BudgetKind, CapabilityBudget, CapabilityClaims, CapabilityToken,
    ResourceScope, Usage,
};
pub use decision::{Evidence, PolicyDecision, PolicyInput, Verdict};
pub use digest::{canonical_json, sha256_hex, sha256_of_file};
pub use event::{
    AuditEvent, BudgetCharge, BudgetShortage, CollectionAlarm, CollectionStatus, DecisionRecord,
    EventKind, GENESIS_HASH,
};
pub use provenance::{
    AgentMessage, ArgumentSpan, EvidenceKind, ObservedInput, Provenance, ProvenanceReport,
    SourceKind, SpanId, SpanRole, SubSpan, TaintLabel, Trust,
};
pub use sandbox::{
    FileAccess, NetworkPolicy, ResourceLimits, SandboxBackend, SandboxError, SandboxExit,
    SandboxId, SandboxSpec, SandboxStatus,
};
pub use traits::{AuditError, AuditSink, PolicyEngine, SemanticScorer, TaintAnalyzer, TaintError};
pub use version::{ContractVersion, VersionError};
