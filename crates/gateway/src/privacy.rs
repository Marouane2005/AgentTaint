//! Which parts of an event anybody who has the log can read, once it is
//! protected. Everything else is hidden, also a field that is added later.

use agent_os_audit_log::{KeyError, Keyring, Mode, Place, PrivacyError};
use agent_os_contracts::{EventKind, PolicyDecision};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::path::PathBuf;

/// Hides text in the audit log from whoever has the log and not the keys. It
/// protects a recording as well.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacyConfig {
    pub mode: Mode,
    /// A file that `audit-key init` made. Whoever has it can read the log.
    pub keys: PathBuf,
}

impl PrivacyConfig {
    pub(crate) fn open(&self) -> Result<Privacy, KeyError> {
        Ok(Privacy { mode: self.mode, keys: Keyring::read(&self.keys)? })
    }
}

/// What a payload keeps readable: what a decision was and who asked, and what is
/// needed to answer it and to go on after a restart. None if nothing in it is
/// sensitive.
fn readable(kind: EventKind) -> Option<&'static [&'static str]> {
    Some(match kind {
        EventKind::Decision => &[
            "action/agent_id",
            "action/arguments/*/kind",
            "action/contract_version",
            "action/operation",
            "action/session_id",
            "action/target/?",
            "approval",
            "capabilities",
            "decided_in_us",
            // These are keyed before the gateway uses them.
            "decision/action_digest",
            "decision/decision_id",
            "decision/input_digest",
            "decision/contract_version",
            "decision/evidence/*/argument/?",
            "decision/evidence/*/critical",
            "decision/evidence/*/kinds",
            "decision/evidence/*/label",
            "decision/evidence/*/role",
            "decision/evidence/*/tainted",
            "decision/labels/*",
            "decision/matched_rules",
            "decision/policy_digest",
            "decision/reason_code",
            "decision/verdict",
            // Counted again after a restart.
            "reserved",
            "shortages",
        ],
        EventKind::InputObserved => &["bytes", "label", "source", "tainted", "to", "trust"],
        EventKind::CapabilityPresented => &[
            "budget",
            "contract_version",
            "expires_at_ms",
            "issuer",
            "operations",
            "parents",
            "revocation_id",
            "session_id",
            "subject_agent",
        ],
        EventKind::SandboxRan => &[
            "denied/*/call/?",
            "denied/*/error/?",
            "denied_omitted",
            "duration_ms",
            "exit",
            "files/origin/label",
            "files/origin/tainted",
            "files/read/*/label",
            "files/read/*/tainted",
            "files/read_omitted",
            "files/written_omitted",
            "sandbox",
            "spec/agent_id",
            "spec/contract_version",
            "spec/limits",
            "spec/network",
            "spec/session_id",
        ],
        // The rest has values of arguments in it, such as the business key and
        // amounts, hashes that would confirm a guess, and what operators wrote.
        EventKind::CallJournaled => &[
            "business_key_trust",
            "call_id",
            "compensation_id",
            "decision",
            "epoch",
            "event",
            "evidence",
            "outcome",
            "output_attested",
            "parent_call_id",
            "supersede",
            "token_sha256",
            "tool/?",
        ],
        EventKind::ApprovalConsumed
        | EventKind::ApprovalGranted
        | EventKind::ApprovalDenied
        | EventKind::CapabilityRevoked
        | EventKind::AgentSpawned
        | EventKind::SessionStopped
        | EventKind::RoleChanged
        | EventKind::ControlAction
        | EventKind::PolicyActivated
        | EventKind::BudgetCharged
        | EventKind::LogRecovered => return None,
    })
}

/// The payload to append, which is the same without `privacy`.
pub(crate) fn stored<'a>(
    privacy: Option<&Privacy>,
    place: Place<'_>,
    payload: &'a Value,
) -> Result<Cow<'a, Value>, PrivacyError> {
    match privacy {
        Some(privacy) => privacy.protect(place, payload).map(Cow::Owned),
        None => Ok(Cow::Borrowed(payload)),
    }
}

pub(crate) struct Privacy {
    pub mode: Mode,
    pub keys: Keyring,
}

impl Privacy {
    fn protect(&self, place: Place<'_>, payload: &Value) -> Result<Value, PrivacyError> {
        // A gateway has to read its journal again to settle calls, and hashes do
        // not say what was sent or how much. So it is encrypted in both modes,
        // like a recording.
        let mode = match place.kind {
            EventKind::CallJournaled => Mode::Encrypt,
            _ => self.mode,
        };
        match readable(place.kind) {
            Some(clear) => self.keys.protect(mode, place, payload, clear),
            None => Ok(payload.clone()),
        }
    }

    /// Everybody who sees a decision sees these digests, and whoever guesses the
    /// arguments could check it with plain ones. `action` is the keyed digest.
    pub fn key_digests(&self, decision: &mut PolicyDecision, action: &str) {
        let keyed = |digest: &str| self.keys.digests(digest).swap_remove(0);
        decision.action_digest = action.to_owned();
        decision.decision_id = keyed(&decision.decision_id);
        if !decision.input_digest.is_empty() {
            decision.input_digest = keyed(&decision.input_digest);
        }
    }
}
