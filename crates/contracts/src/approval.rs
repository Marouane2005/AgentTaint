use crate::ContractVersion;
use serde::{Deserialize, Serialize};

/// What a human approved: one held decision, for one exact action, until a
/// deadline. Signed by the approver key, which the gateway does not hold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalClaims {
    pub contract_version: ContractVersion,
    pub decision_id: String,
    pub action_digest: String,
    pub session_id: String,
    pub approver: String,
    pub expires_at_ms: u64,
}
