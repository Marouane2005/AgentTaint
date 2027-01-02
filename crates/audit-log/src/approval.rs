use crate::verify::Record;
use agent_os_contracts::{ApprovalClaims, DecisionRecord, EventKind, PolicyDecision, Verdict};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Serialize, de::DeserializeOwned};
use std::collections::{HashMap, HashSet};

const APPROVAL: &str = "agent-os/approval/v1\n";
/// Part of the signed text, so a denial cannot be passed off as an approval.
const DENIAL: &str = "agent-os/denial/v1\n";
const STOP: &str = "agent-os/stop/v1\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalError {
    #[error("approval is malformed or not signed by the approver")]
    Invalid,
    #[error("approval has expired")]
    Expired,
    #[error("approval was already used")]
    Spent,
    #[error("approval does not refer to a held decision")]
    UnknownDecision,
    #[error("approval is for a different action")]
    WrongAction,
}

/// Encodes and signs an approval. The result may pass through untrusted hands:
/// it is worthless for any action but the one it names.
pub fn sign_approval(claims: &ApprovalClaims, key: &SigningKey) -> serde_json::Result<String> {
    sign_statement(APPROVAL, claims, key)
}

/// Encodes and signs a denial of the action `claims` describes.
pub fn sign_denial(claims: &ApprovalClaims, key: &SigningKey) -> serde_json::Result<String> {
    sign_statement(DENIAL, claims, key)
}

/// Text that ends a session for good.
pub fn sign_stop(session_id: &str, key: &SigningKey) -> String {
    let signature = key.sign(format!("{STOP}{session_id}").as_bytes());
    URL_SAFE_NO_PAD.encode(signature.to_bytes())
}

/// Encodes and signs any statement. `domain` is part of the signed text, so it
/// cannot be passed off as a statement of another kind.
pub fn sign_statement(
    domain: &str,
    statement: &impl Serialize,
    key: &SigningKey,
) -> serde_json::Result<String> {
    let body = URL_SAFE_NO_PAD.encode(serde_json::to_string(statement)?);
    let signature = key.sign(format!("{domain}{body}").as_bytes());
    Ok(format!("{body}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes())))
}

/// What [`sign_statement`] encoded, if `key` signed it for this `domain`.
pub fn open_statement<T: DeserializeOwned>(
    domain: &str,
    token: &str,
    key: &VerifyingKey,
) -> Option<T> {
    let (body, signature) = token.split_once('.')?;
    let signature = Signature::from_slice(&URL_SAFE_NO_PAD.decode(signature).ok()?).ok()?;
    key.verify_strict(format!("{domain}{body}").as_bytes(), &signature).ok()?;
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).ok()?).ok()
}

/// Tracks held decisions, which of them were already approved and used, and
/// which actions were denied. Its state is rebuilt from the audit log, so a
/// restart does not revive a spent approval or forget a denial.
pub struct ApprovalLedger {
    approver: VerifyingKey,
    /// Decision id to the action and session it held.
    held: HashMap<String, (String, String)>,
    spent: HashSet<String>,
    /// Action digest and session.
    denied: HashSet<(String, String)>,
    stopped: HashSet<String>,
}

impl ApprovalLedger {
    pub fn new(approver: VerifyingKey) -> Self {
        Self {
            approver,
            held: HashMap::new(),
            spent: HashSet::new(),
            denied: HashSet::new(),
            stopped: HashSet::new(),
        }
    }

    /// Replays one verified audit record.
    pub fn restore(&mut self, record: &Record) {
        match record.event.kind {
            EventKind::Decision => {
                if let Ok(found) = serde_json::from_str::<DecisionRecord>(record.payload.get()) {
                    self.hold(&found.decision, &record.event.session_id);
                }
            }
            EventKind::ApprovalConsumed => self.spent.extend(record.event.decision_id.clone()),
            EventKind::ApprovalDenied => {
                if let Ok(claims) = serde_json::from_str::<ApprovalClaims>(record.payload.get()) {
                    self.record_denial(&claims);
                }
            }
            EventKind::SessionStopped => {
                self.stopped.insert(record.event.session_id.clone());
            }
            EventKind::ApprovalGranted
            | EventKind::InputObserved
            | EventKind::AgentSpawned
            | EventKind::CapabilityPresented
            | EventKind::SandboxRan
            | EventKind::RoleChanged
            | EventKind::ControlAction
            | EventKind::CapabilityRevoked
            | EventKind::PolicyActivated
            | EventKind::CallJournaled
            | EventKind::BudgetCharged
            | EventKind::LogRecovered => {}
        }
    }

    pub fn hold(&mut self, decision: &PolicyDecision, session_id: &str) {
        if decision.verdict == Verdict::Confirm {
            self.held.insert(
                decision.decision_id.clone(),
                (decision.action_digest.clone(), session_id.to_owned()),
            );
        }
    }

    /// Unused held decisions for exactly this action.
    pub fn held_for<'a>(
        &'a self,
        action_digest: &'a str,
        session_id: &'a str,
    ) -> impl Iterator<Item = &'a str> {
        self.held
            .iter()
            .filter(move |(id, (action, session))| {
                action == action_digest && session == session_id && !self.spent.contains(*id)
            })
            .map(|(id, _)| id.as_str())
    }

    /// Whether the action was denied in this session, or waits for an answer.
    pub fn knows(&self, action_digest: &str, session_id: &str) -> bool {
        self.is_denied(action_digest, session_id)
            || self.held_for(action_digest, session_id).next().is_some()
    }

    /// Accepts a token once. The decision is spent as soon as this returns
    /// `Ok`, whatever happens to the action afterwards.
    pub fn redeem(
        &mut self,
        token: &str,
        action_digest: &str,
        session_id: &str,
        now_ms: u64,
    ) -> Result<ApprovalClaims, ApprovalError> {
        let claims = open_statement::<ApprovalClaims>(APPROVAL, token, &self.approver)
            .ok_or(ApprovalError::Invalid)?;
        if self.spent.contains(&claims.decision_id) {
            return Err(ApprovalError::Spent);
        }
        if now_ms >= claims.expires_at_ms {
            return Err(ApprovalError::Expired);
        }
        self.check_binding(&claims, action_digest, session_id)?;
        self.held.remove(&claims.decision_id);
        self.spent.insert(claims.decision_id.clone());
        Ok(claims)
    }

    /// Accepts a denial. The action stays refused in this session, and no
    /// approval for the same decision is accepted any more.
    pub fn deny(
        &mut self,
        token: &str,
        action_digest: &str,
        session_id: &str,
    ) -> Result<ApprovalClaims, ApprovalError> {
        let claims = open_statement::<ApprovalClaims>(DENIAL, token, &self.approver)
            .ok_or(ApprovalError::Invalid)?;
        self.check_binding(&claims, action_digest, session_id)?;
        self.record_denial(&claims);
        Ok(claims)
    }

    pub fn is_denied(&self, action_digest: &str, session_id: &str) -> bool {
        self.denied.contains(&(action_digest.to_owned(), session_id.to_owned()))
    }

    /// Ends a session if the approver signed `text`. Nothing continues it.
    pub fn stop(&mut self, text: &str, session_id: &str) -> bool {
        let bytes = URL_SAFE_NO_PAD.decode(text.trim()).ok();
        let signature = bytes.and_then(|bytes| Signature::from_slice(&bytes).ok());
        let statement = format!("{STOP}{session_id}");
        let valid = signature
            .is_some_and(|s| self.approver.verify_strict(statement.as_bytes(), &s).is_ok());
        if valid {
            self.stopped.insert(session_id.to_owned());
        }
        valid
    }

    pub fn is_stopped(&self, session_id: &str) -> bool {
        self.stopped.contains(session_id)
    }

    fn record_denial(&mut self, claims: &ApprovalClaims) {
        self.held.remove(&claims.decision_id);
        self.spent.insert(claims.decision_id.clone());
        self.denied.insert((claims.action_digest.clone(), claims.session_id.clone()));
    }

    fn check_binding(
        &self,
        claims: &ApprovalClaims,
        action_digest: &str,
        session_id: &str,
    ) -> Result<(), ApprovalError> {
        let (held_action, held_session) =
            self.held.get(&claims.decision_id).ok_or(ApprovalError::UnknownDecision)?;
        let matches = [held_action, &claims.action_digest].iter().all(|a| *a == action_digest)
            && [held_session, &claims.session_id].iter().all(|s| *s == session_id);
        if !matches {
            return Err(ApprovalError::WrongAction);
        }
        Ok(())
    }
}
