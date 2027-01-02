//! Everything a gateway learns from outside while it handles a request: the
//! time, the answers of approvers, random numbers and whether a write worked.
//! It can be recorded, and played back to handle the request again.

use crate::Chain;
use crate::agents::Spawn;
use crate::budgets::Bill;
use agent_os_audit_log::{Keyring, PrivacyError, unseal};
use agent_os_contracts::{ActionRequest, AuditError, RiskTier, SourceKind, Trust, Usage};
use agent_os_replay_db::{Recorder, Step};
use agent_os_rewind::Entry;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::VecDeque;

/// A request to a gateway, as it is recorded.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Call {
    Observe {
        session: String,
        source: SourceKind,
        trust: Trust,
        origin: String,
        content: String,
        /// More that is recorded about the content.
        #[serde(default, skip_serializing_if = "Map::is_empty")]
        details: Map<String, Value>,
    },
    Authorize {
        chain: Chain,
        request: ActionRequest,
        risk: RiskTier,
        approval: Option<String>,
        #[serde(default, skip_serializing_if = "Usage::is_zero")]
        needs: Usage,
    },
    Spawn {
        session: String,
        chain: Chain,
        new: Spawn,
    },
    Send {
        session: String,
        chain: Chain,
        to: String,
        text: String,
    },
    Identify {
        session: String,
        chain: Chain,
    },
    Ran {
        session: String,
        decision_id: String,
        run: Value,
    },
    Journaled {
        session: String,
        decision_id: Option<String>,
        entry: Entry,
    },
    Charge {
        session: String,
        bill: Bill,
    },
}

/// How an append to the log ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Write {
    Done,
    /// It failed, but only after the event was on disk. It is there when the
    /// log is opened again.
    Unsealed,
    Failed,
}

#[derive(Default)]
pub(crate) enum World {
    #[default]
    Live,
    Recorded(Recorder, Option<Step>),
    /// `strayed` is set when something is asked that was not asked before.
    Played {
        answers: VecDeque<Value>,
        strayed: bool,
    },
}

impl World {
    /// Asks the world outside with `real`, or gives its recorded answer.
    pub fn ask<T: Serialize + DeserializeOwned>(
        &mut self,
        fallback: T,
        real: impl FnOnce() -> T,
    ) -> T {
        if let Self::Played { .. } = self {
            return self.played().unwrap_or(fallback);
        }
        let answer = real();
        self.note(&answer);
        answer
    }

    /// The next recorded answer, if this is a replay.
    pub fn played<T: DeserializeOwned>(&mut self) -> Option<T> {
        let Self::Played { answers, strayed } = self else { return None };
        let answer = answers.pop_front().and_then(|value| serde_json::from_value(value).ok());
        *strayed |= answer.is_none();
        answer
    }

    /// Records an answer that is known only afterwards.
    pub fn note(&mut self, answer: &impl Serialize) {
        if let Self::Recorded(_, Some(step)) = self {
            // What cannot be written cannot be read back, and strays then.
            step.answers.push(serde_json::to_value(answer).unwrap_or_default());
        }
    }

    /// `next` is the number of the next event.
    pub fn begin(&mut self, next: u64, call: impl FnOnce() -> Call) {
        if let Self::Recorded(_, step) = self {
            let call = serde_json::to_value(call()).unwrap_or_default();
            *step = Some(Step { first: next, next, call, answers: Vec::new() });
        }
    }

    /// Nothing may come of a request that was not recorded. With `keys`, it is
    /// recorded encrypted.
    pub fn finish(&mut self, next: u64, keys: Option<&Keyring>) -> Result<(), AuditError> {
        let Self::Recorded(recorder, step) = self else { return Ok(()) };
        let Some(mut step) = step.take() else { return Ok(()) };
        step.next = next;
        if let Some(keys) = keys {
            let inside = json!({ "call": step.call, "answers": step.answers });
            step.call =
                keys.seal(&place_of(&step), &inside).map_err(|e| AuditError(e.to_string()))?;
            step.answers.clear();
        }
        recorder.add(&step).map_err(|e| AuditError(format!("cannot record: {e}")))
    }
}

fn place_of(step: &Step) -> Value {
    json!({ "step": [step.first, step.next] })
}

/// Where the configuration of a run belongs that begins with event `first`.
pub(crate) fn place_of_run(first: u64) -> Value {
    json!({ "run": first })
}

/// A step as it was before [`World::finish`] encrypted it, if it did.
pub(crate) fn open_step(mut step: Step, keys: Option<&Keyring>) -> Result<Step, PrivacyError> {
    let place = place_of(&step);
    let (mut inside, key) = unseal(keys, &place, step.call.take())?;
    if key.is_none() {
        step.call = inside;
        return Ok(step);
    }
    let answers = inside.get_mut("answers").map(Value::take);
    let Some(Value::Array(answers)) = answers else {
        return Err(PrivacyError::Damaged(place.to_string()));
    };
    step.answers = answers;
    step.call = inside.get_mut("call").map(Value::take).unwrap_or_default();
    Ok(step)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{Config, Gateway, Outcome};
    use agent_os_audit_log::generate_key_pair;
    use agent_os_contracts::{ContractVersion, OperationKind, Verdict};

    #[test]
    fn invariant_06_nothing_comes_of_a_request_that_was_not_recorded() {
        let dir = tempfile::tempdir().unwrap();
        generate_key_pair(dir.path(), "log").unwrap();
        generate_key_pair(dir.path(), "approver").unwrap();
        let path = dir.path().join("agenttaint.json");
        std::fs::write(&path, serde_json::to_string(&Config::starter()).unwrap()).unwrap();
        let mut gateway = Gateway::open(&Config::load(&path).unwrap()).unwrap();
        let ask = |gateway: &mut Gateway| {
            let request = ActionRequest {
                contract_version: ContractVersion::CURRENT,
                agent_id: "agent".into(),
                session_id: "s".into(),
                operation: OperationKind::McpTool,
                target: "notes.list".into(),
                arguments: Default::default(),
                declared_lineage: Default::default(),
                observed_inputs: Vec::new(),
            };
            gateway.authorize(request, RiskTier::Low, None)
        };
        assert!(matches!(ask(&mut gateway), Outcome::Released(_)));
        let full = Recorder::open(std::path::Path::new("/dev/full")).unwrap();
        gateway.world = World::Recorded(full, None);
        let outcome = ask(&mut gateway);
        assert!(matches!(outcome, Outcome::Blocked(_)));
        let decision = outcome.decision();
        assert_eq!(
            (decision.verdict, decision.reason_code.as_str()),
            (Verdict::Block, "audit-unavailable")
        );
        let (source, trust) = (SourceKind::WebPage, Trust::Untrusted);
        assert!(gateway.observe("s", source, trust, "page", "text".into()).is_err());
    }
}
