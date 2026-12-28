use crate::{ContractVersion, OperationKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Resources a capability covers: an exact name, or a prefix ending in `*`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ResourceScope(pub String);

impl ResourceScope {
    /// True when everything `other` covers is also covered by `self`.
    pub fn covers(&self, other: &Self) -> bool {
        match self.0.strip_suffix('*') {
            Some(prefix) => other.0.strip_suffix('*').unwrap_or(&other.0).starts_with(prefix),
            None => self.0 == other.0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityBudget {
    pub max_calls: u64,
    pub max_children: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityClaims {
    pub contract_version: ContractVersion,
    pub issuer: String,
    pub subject_agent: String,
    pub session_id: String,
    pub operations: Vec<OperationKind>,
    pub resources: BTreeSet<ResourceScope>,
    pub budget: CapabilityBudget,
    pub expires_at_ms: u64,
    pub revocation_id: String,
    /// Revocation ids of every ancestor, root first. Revoking any of them
    /// revokes this capability.
    pub parents: Vec<String>,
}

/// Claims plus the issuer's detached signature (hex).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityToken {
    pub claims: CapabilityClaims,
    pub signature: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AttenuationError {
    #[error("child belongs to another session")]
    Session,
    #[error("child permits an operation its parent does not")]
    Operation,
    #[error("child covers a resource its parent does not")]
    Resource,
    #[error("child budget exceeds its parent")]
    Budget,
    #[error("child outlives its parent")]
    Expiry,
    #[error("child does not record its parent's revocation chain")]
    Lineage,
}

impl CapabilityClaims {
    /// Checks that `child` grants no more than `self` and stays revocable
    /// through it.
    pub fn check_attenuation(&self, child: &Self) -> Result<(), AttenuationError> {
        if child.session_id != self.session_id {
            return Err(AttenuationError::Session);
        }
        if child.operations.iter().any(|op| !self.operations.contains(op)) {
            return Err(AttenuationError::Operation);
        }
        if child.resources.iter().any(|r| !self.resources.iter().any(|own| own.covers(r))) {
            return Err(AttenuationError::Resource);
        }
        if child.budget.max_calls > self.budget.max_calls
            || child.budget.max_children > self.budget.max_children
        {
            return Err(AttenuationError::Budget);
        }
        if child.expires_at_ms > self.expires_at_ms {
            return Err(AttenuationError::Expiry);
        }
        if !child.parents.iter().eq(self.parents.iter().chain([&self.revocation_id])) {
            return Err(AttenuationError::Lineage);
        }
        Ok(())
    }

    pub fn is_live(&self, now_ms: u64, revoked: &BTreeSet<String>) -> bool {
        now_ms < self.expires_at_ms
            && !self.parents.iter().chain([&self.revocation_id]).any(|id| revoked.contains(id))
    }
}
