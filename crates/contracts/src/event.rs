use crate::{ActionRequest, ApprovalClaims, BudgetKind, ContractVersion, PolicyDecision, Usage};
use serde::{Deserialize, Serialize};

/// Previous-hash link of the first event.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Decision,
    InputObserved,
    ApprovalConsumed,
    /// A person approved a held decision. Kept in the approver's own log.
    ApprovalGranted,
    /// A person refused a held decision. Kept in the approver's log, and in the
    /// gateway's once it acts on it.
    ApprovalDenied,
    /// The issuer took a capability back, and with it all that came from it.
    CapabilityRevoked,
    /// A capability was used in its session for the first time. Its claims say
    /// what it grants.
    CapabilityPresented,
    /// An agent started another one, which got the capability named here.
    AgentSpawned,
    /// A command that was allowed ran in a sandbox: with which grants, how it
    /// ended, and what it was refused.
    SandboxRan,
    /// The approver ended a session for good.
    SessionStopped,
    /// Somebody got another role in the control plane, or lost it. Kept in the
    /// approver's log.
    RoleChanged,
    /// Somebody did something else in the control plane, or tried to. Kept in
    /// the approver's log.
    ControlAction,
    /// A gateway began to decide under another signed policy bundle.
    PolicyActivated,
    /// A call that a contract covers was about to be forwarded, was forwarded,
    /// got its answer or came into doubt, or an operator settled one.
    CallJournaled,
    /// Tokens, money or network bytes were counted against capabilities.
    BudgetCharged,
    /// Bytes past the signed head were discarded after an interrupted append.
    LogRecovered,
}

/// Envelope of one audit record. The payload is stored next to it and bound by
/// `payload_hash`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    pub contract_version: ContractVersion,
    pub sequence: u64,
    pub session_id: String,
    pub kind: EventKind,
    pub payload_hash: String,
    pub previous_hash: String,
    pub timestamp_ms: u64,
    pub decision_id: Option<String>,
}

/// Payload of an [`EventKind::Decision`] event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DecisionRecord {
    pub decision: PolicyDecision,
    /// The action, with free-text arguments replaced by their digests.
    pub action: ActionRequest,
    /// The approval this decision used up, if any.
    pub approval: Option<ApprovalClaims>,
    /// The capabilities it was made under: the operator's first, the agent's
    /// last. A released action counts against the budget of each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    /// How long the gateway took, in microseconds, up to writing this record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_in_us: Option<u64>,
    /// Counted against the budget of each of these capabilities, until a
    /// [`EventKind::BudgetCharged`] event with this decision id says what it
    /// really came to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserved: Option<Usage>,
    /// The budgets that are used up, or too small for this action.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shortages: Vec<BudgetShortage>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetShortage {
    /// Whose budget it is.
    pub capability: String,
    pub budget: BudgetKind,
    pub limit: u64,
    pub used: u64,
    /// What the action would have taken at least.
    pub wanted: u64,
}

/// Payload of an [`EventKind::BudgetCharged`] event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetCharge {
    pub capabilities: Vec<String>,
    /// If the event has a decision id, everything that this action used or
    /// reserved so far. It takes the place of the amount before. Without one,
    /// it is added.
    pub used: Usage,
    /// Nothing more is counted for this action.
    pub settled: bool,
}

/// What a collector knows about its copy of a log, stored next to the copy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectionStatus {
    pub contract_version: ContractVersion,
    pub tried_at_ms: u64,
    /// The last transfer that continued the copy.
    pub contact_at_ms: Option<u64>,
    /// Why the last attempt failed.
    pub error: Option<String>,
    /// The first transfer that did not continue the copy. It stays, whatever
    /// arrives later: a log that is right again was changed twice.
    pub alarm: Option<CollectionAlarm>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectionAlarm {
    pub at_ms: u64,
    pub error: String,
}

impl CollectionStatus {
    /// Name of the file in the folder of a copy.
    pub const FILE: &str = "status.json";
}
