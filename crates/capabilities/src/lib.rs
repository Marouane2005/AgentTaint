//! Capability tokens: what one agent may do in one session, how often, and
//! until when.
//!
//! An agent presents its whole [`Chain`], from the token the operator issued
//! down to its own. That way every link is checked against the one above it,
//! and a call counts against the budget of everyone who passed the right on.

mod budget;

pub use budget::{Budgets, Step, is_metered};

use agent_os_contracts::{
    ActionRequest, AttenuationError, CapabilityClaims, CapabilityToken, OperationKind,
    ResourceScope, canonical_json,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::collections::{BTreeSet, HashMap};
use url::Url;

const CAPABILITY: &str = "agent-os/capability/v1\n";
/// Part of the signed text, so that neither can be passed off as the other.
const REVOCATION: &str = "agent-os/revocation/v1\n";
/// Longest line of delegation. Bounds the work one request can cause.
const MAX_CHAIN: usize = 16;

/// Tokens from the operator's own (first) to the agent's (last).
pub type Chain = Vec<CapabilityToken>;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CapabilityError {
    #[error("no capability was presented")]
    Missing,
    #[error("capability is malformed or not signed by the issuer")]
    Invalid,
    #[error("capability grants more than the one it comes from: {0}")]
    Escalation(#[from] AttenuationError),
    #[error("capability is for another agent or session")]
    WrongHolder,
    #[error("capability has expired")]
    Expired,
    #[error("capability was revoked")]
    Revoked,
    #[error("capability does not grant this action")]
    NotGranted,
    /// Of calls or helpers. The other budgets hold an action for a person.
    #[error("capability is used up")]
    Exhausted,
}

impl CapabilityError {
    /// The reason recorded with the decision.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing => "capability-missing",
            Self::Invalid | Self::Escalation(_) => "capability-invalid",
            Self::WrongHolder => "capability-of-another-holder",
            Self::Expired => "capability-expired",
            Self::Revoked => "capability-revoked",
            Self::NotGranted => "capability-not-granted",
            Self::Exhausted => "capability-exhausted",
        }
    }
}

/// Ids name files, so they are plain words.
pub fn is_id(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn sign(claims: CapabilityClaims, key: &SigningKey) -> Result<CapabilityToken, CapabilityError> {
    if !is_id(&claims.revocation_id) {
        return Err(CapabilityError::Invalid);
    }
    let signature = hex::encode(key.sign(signed_text(&claims)?.as_bytes()).to_bytes());
    Ok(CapabilityToken { claims, signature })
}

fn signed_text(claims: &CapabilityClaims) -> Result<String, CapabilityError> {
    let value = serde_json::to_value(claims).map_err(|_| CapabilityError::Invalid)?;
    Ok(format!("{CAPABILITY}{}", canonical_json(&value)))
}

fn is_signed(key: &VerifyingKey, text: &str, signature: &str) -> bool {
    let bytes = hex::decode(signature).ok();
    let signature = bytes.and_then(|bytes| Signature::from_slice(&bytes).ok());
    signature.is_some_and(|signature| key.verify_strict(text.as_bytes(), &signature).is_ok())
}

/// Issues the first token of a chain.
pub fn issue(claims: CapabilityClaims, key: &SigningKey) -> Result<Chain, CapabilityError> {
    if !claims.parents.is_empty() {
        return Err(CapabilityError::Escalation(AttenuationError::Lineage));
    }
    Ok(vec![sign(claims, key)?])
}

/// Extends `chain` by a token that grants no more than its last one.
pub fn delegate(
    chain: &[CapabilityToken],
    claims: CapabilityClaims,
    key: &SigningKey,
) -> Result<Chain, CapabilityError> {
    let mut longer = chain.to_vec();
    longer.push(sign(claims, key)?);
    check_chain(&longer, &key.verifying_key())?;
    Ok(longer)
}

/// Text that revokes a capability and everything delegated from it.
pub fn revoke(id: &str, key: &SigningKey) -> Result<String, CapabilityError> {
    if !is_id(id) {
        return Err(CapabilityError::Invalid);
    }
    Ok(hex::encode(key.sign(format!("{REVOCATION}{id}").as_bytes()).to_bytes()))
}

/// The claims of the last token, if every token is signed and grants no more
/// than the one before.
fn check_chain<'a>(
    chain: &'a [CapabilityToken],
    issuer: &VerifyingKey,
) -> Result<&'a CapabilityClaims, CapabilityError> {
    let (first, rest) = chain.split_first().ok_or(CapabilityError::Missing)?;
    if chain.len() > MAX_CHAIN {
        return Err(CapabilityError::Invalid);
    }
    for token in chain {
        let signed = is_signed(issuer, &signed_text(&token.claims)?, &token.signature);
        if !signed || !is_id(&token.claims.revocation_id) {
            return Err(CapabilityError::Invalid);
        }
    }
    if !first.claims.parents.is_empty() {
        return Err(CapabilityError::Escalation(AttenuationError::Lineage));
    }
    let mut last = &first.claims;
    for token in rest {
        last.check_attenuation(&token.claims)?;
        last = &token.claims;
    }
    Ok(last)
}

/// What an action acts on, in the form that scopes are written in: the tool
/// name, the agent, the address, the file, or the folder a command runs in.
pub fn resource(request: &ActionRequest) -> Option<String> {
    let argument = |name: &str| request.arguments.get(name)?.value.as_str();
    match request.operation {
        OperationKind::McpTool | OperationKind::IpcSend | OperationKind::AgentSpawn => {
            Some(request.target.clone())
        }
        OperationKind::HttpRequest => {
            let url = Url::parse(argument("url")?).ok()?;
            let path = url.path().to_ascii_lowercase();
            // Some servers read these as a way out of the granted prefix.
            let clear =
                !["%2f", "%5c", "%2e", "%25", "//", "..;"].iter().any(|code| path.contains(code));
            (clear && url.username().is_empty() && url.password().is_none()).then(|| url.into())
        }
        OperationKind::FileOpen | OperationKind::FileWrite => argument("path").map(str::to_owned),
        OperationKind::ShellExec => argument("working_dir").map(str::to_owned),
    }
}

/// Checks capabilities and keeps count. Its state is rebuilt from the audit
/// log, so a restart gives nobody a fresh budget or a revoked right back.
pub struct CapabilityLedger {
    issuer: VerifyingKey,
    calls: HashMap<String, u64>,
    children: HashMap<String, BTreeSet<String>>,
    revoked: BTreeSet<String>,
    /// What is counted in amounts and not in calls.
    pub budgets: Budgets,
}

impl CapabilityLedger {
    pub fn new(issuer: VerifyingKey) -> Self {
        let (calls, children) = (HashMap::new(), HashMap::new());
        Self { issuer, calls, children, revoked: BTreeSet::new(), budgets: Budgets::default() }
    }

    /// Checks that `chain` allows `request` now. Counts nothing: that happens
    /// with [`Self::record`] once the action is released.
    pub fn check(
        &self,
        chain: &[CapabilityToken],
        request: &ActionRequest,
        now_ms: u64,
    ) -> Result<(), CapabilityError> {
        let claims = self.authenticate(chain, &request.session_id, now_ms)?;
        if claims.subject_agent != request.agent_id {
            return Err(CapabilityError::WrongHolder);
        }
        // An exact scope: what the action names must be covered as it stands.
        let granted = resource(request).filter(|r| !r.ends_with('*')).is_some_and(|resource| {
            let resource = ResourceScope(resource);
            claims.operations.contains(&request.operation)
                && claims.resources.iter().any(|own| own.covers(&resource))
        });
        if !granted {
            return Err(CapabilityError::NotGranted);
        }
        for token in chain {
            let used = self.calls.get(&token.claims.revocation_id).copied().unwrap_or_default();
            if used >= token.claims.budget.max_calls {
                return Err(CapabilityError::Exhausted);
            }
        }
        self.check_children(chain)
    }

    /// The claims of whoever presents `chain`, if it is in force in `session`.
    /// Says nothing about what they may do.
    pub fn authenticate<'a>(
        &self,
        chain: &'a [CapabilityToken],
        session: &str,
        now_ms: u64,
    ) -> Result<&'a CapabilityClaims, CapabilityError> {
        let claims = check_chain(chain, &self.issuer)?;
        if claims.session_id != session {
            return Err(CapabilityError::WrongHolder);
        }
        if chain.iter().any(|token| self.revoked.contains(&token.claims.revocation_id)) {
            return Err(CapabilityError::Revoked);
        }
        if now_ms >= claims.expires_at_ms {
            return Err(CapabilityError::Expired);
        }
        Ok(claims)
    }

    /// Checks that no link of `chain` has more children than it may.
    pub fn check_children(&self, chain: &[CapabilityToken]) -> Result<(), CapabilityError> {
        for (parent, child) in chain.iter().zip(chain.iter().skip(1)) {
            let known = self.children.get(&parent.claims.revocation_id);
            let is_new = !known.is_some_and(|k| k.contains(&child.claims.revocation_id));
            let count = known.map_or(0, BTreeSet::len);
            if is_new && count >= parent.claims.budget.max_children as usize {
                return Err(CapabilityError::Exhausted);
            }
        }
        Ok(())
    }

    /// Released actions and children so far, as counted against the budget.
    pub fn used(&self, id: &str) -> (u64, usize) {
        let calls = self.calls.get(id).copied().unwrap_or_default();
        (calls, self.children.get(id).map_or(0, BTreeSet::len))
    }

    /// Counts `child` as delegated from `parent`, before it was ever used.
    pub fn record_child(&mut self, parent: &str, child: &str) {
        self.children.entry(parent.to_owned()).or_default().insert(child.to_owned());
    }

    /// Counts one released action against every capability in `ids`, which are
    /// the ids of a chain.
    pub fn record(&mut self, ids: &[String]) {
        for id in ids {
            *self.calls.entry(id.clone()).or_default() += 1;
        }
        for (parent, child) in ids.iter().zip(ids.iter().skip(1)) {
            self.record_child(parent, child);
        }
    }

    /// The agent that `chain` belongs to, if it is genuine.
    pub fn holder<'a>(&self, chain: &'a [CapabilityToken]) -> Result<&'a str, CapabilityError> {
        Ok(&check_chain(chain, &self.issuer)?.subject_agent)
    }

    /// Takes over a revocation that was accepted before.
    pub fn restore_revocation(&mut self, id: &str) {
        self.revoked.insert(id.to_owned());
    }

    /// Accepts a revocation if the issuer signed it.
    pub fn revoke(&mut self, id: &str, text: &str) -> bool {
        let valid = is_signed(&self.issuer, &format!("{REVOCATION}{id}"), text.trim());
        if valid {
            self.revoked.insert(id.to_owned());
        }
        valid
    }

    pub fn is_revoked(&self, id: &str) -> bool {
        self.revoked.contains(id)
    }
}

/// Ids of a chain, first to last.
pub fn ids(chain: &[CapabilityToken]) -> Vec<String> {
    chain.iter().map(|token| token.claims.revocation_id.clone()).collect()
}
