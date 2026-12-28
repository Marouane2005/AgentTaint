use crate::{
    ActionRequest, ContractVersion, EvidenceKind, ProvenanceReport, RiskTier, SpanId, SpanRole,
    TaintLabel, canonical_json, sha256_hex,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Verdict {
    Allow,
    Confirm,
    Block,
}

/// Everything a decision may depend on. Decisions are pure functions of this
/// value and the policy bundle.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PolicyInput {
    pub contract_version: ContractVersion,
    pub request: ActionRequest,
    pub risk: RiskTier,
    /// `None` when the taint analysis was unavailable.
    pub provenance: Option<ProvenanceReport>,
    /// A valid, unspent approval for exactly this action was presented.
    pub approval_validated: bool,
    /// Distinguishes repeated identical actions; recorded, never random.
    pub nonce: u64,
}

impl PolicyInput {
    pub fn digest(&self) -> Result<String, serde_json::Error> {
        Ok(sha256_hex(canonical_json(&serde_json::to_value(self)?)))
    }
}

/// Why one piece of an argument contributed to a decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub argument: String,
    pub pointer: String,
    pub role: SpanRole,
    /// The piece itself, shortened for display.
    pub excerpt: String,
    pub critical: bool,
    pub label: TaintLabel,
    pub tainted: bool,
    pub kinds: BTreeSet<EvidenceKind>,
    pub source_span_ids: BTreeSet<SpanId>,
    pub trusted_span_ids: BTreeSet<SpanId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub contract_version: ContractVersion,
    pub decision_id: String,
    pub verdict: Verdict,
    /// The first matched rule, or the failure that forced a block.
    pub reason_code: String,
    pub matched_rules: Vec<String>,
    pub labels: BTreeMap<String, TaintLabel>,
    pub evidence: Vec<Evidence>,
    pub action_digest: String,
    pub input_digest: String,
    pub policy_digest: String,
}

impl PolicyDecision {
    /// The decision to use when no policy verdict could be produced.
    pub fn fail_closed(
        request: &ActionRequest,
        nonce: u64,
        policy_digest: &str,
        reason_code: &str,
    ) -> Self {
        let action_digest = request.digest();
        Self {
            contract_version: ContractVersion::CURRENT,
            decision_id: sha256_hex(format!("{action_digest}:{nonce}:{reason_code}")),
            verdict: Verdict::Block,
            reason_code: reason_code.to_owned(),
            matched_rules: vec![reason_code.to_owned()],
            labels: request
                .arguments
                .keys()
                .map(|name| (name.clone(), TaintLabel::Unknown))
                .collect(),
            evidence: Vec::new(),
            action_digest,
            input_digest: String::new(),
            policy_digest: policy_digest.to_owned(),
        }
    }
}
