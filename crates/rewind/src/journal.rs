//! The events of the journal and the state they add up to.
//!
//! A [`Ledger`] is what the events in the audit log say. Every new event is
//! checked against it before it is written, and every stored one when the log
//! is read, so both follow the same rules.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Refused, Trust};

/// One journal event, as the audit log stores it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// The lease under which it was written.
    pub epoch: u64,
    #[serde(flatten)]
    pub event: Event,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Event {
    /// A new writer. Its fencing token stays in the fence file.
    LeaseTaken {
        token_sha256: String,
    },
    IntentRecorded {
        call_id: String,
        #[serde(flatten)]
        intent: Intent,
    },
    Forwarded {
        call_id: String,
    },
    ResponseObserved {
        call_id: String,
        payload_sha256: String,
    },
    CancelRequested {
        call_id: String,
    },
    TransportLost {
        call_id: String,
    },
    RestartInDoubt {
        call_id: String,
    },
    OperatorResolved {
        call_id: String,
        #[serde(flatten)]
        resolution: Resolution<Decision>,
        supersede: bool,
    },
    CompensationPlanned {
        compensation_id: String,
        #[serde(flatten)]
        plan: Plan,
    },
    CompensationIntentRecorded {
        compensation_id: String,
        request_sha256: String,
    },
    CompensationForwarded {
        compensation_id: String,
    },
    CompensationResponseObserved {
        compensation_id: String,
        payload_sha256: String,
        #[serde(flatten)]
        outcome: Outcome,
    },
    CompensationTransportLost {
        compensation_id: String,
    },
    CompensationRestartInDoubt {
        compensation_id: String,
    },
    CompensationResolved {
        compensation_id: String,
        #[serde(flatten)]
        resolution: Resolution<CompensationDecision>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reversed_minor: Option<u64>,
        supersede: bool,
    },
    CompensationAdjusted {
        compensation_id: String,
        amount_minor: u64,
        evidence: Evidence,
        note: String,
    },
}

/// A call about to be sent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Intent {
    pub tool: String,
    pub jsonrpc_id: Value,
    pub business_key: String,
    pub business_key_trust: Trust,
    pub arguments_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_call_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum State {
    IntentRecorded,
    Forwarded,
    ResponseObserved,
    CancelRequested,
    InDoubt,
}

/// What an operator established about a call in doubt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Decision {
    ConfirmedApplied,
    ConfirmedNotApplied,
    AcceptedUnknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CompensationDecision {
    CompConfirmedComplete,
    CompConfirmedPartial,
    CompConfirmedFailed,
    CompAcceptedUnknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Evidence {
    ExternallyReconciled,
    ResponseConfirmed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Resolution<D> {
    pub decision: D,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Evidence>,
    pub note: String,
}

/// The one request that would compensate a call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    pub call_id: String,
    pub tool: String,
    pub request_sha256: String,
    /// Hash of the contract's compensation block.
    pub block_sha256: String,
    /// Whether the result it was derived from is only the operator's word.
    pub output_attested: bool,
    /// Whether the block can tell a partial outcome without amounts.
    pub partial_rule: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<Amount>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Amount {
    pub minor: u64,
    pub currency_code: String,
    pub minor_unit_exponent: u8,
}

/// What the answer to a compensating call says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    pub outcome: CompensationState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reversed_minor: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CompensationState {
    CompensationPlanned,
    CompensationComplete,
    CompensationPartial,
    CompensationFailed,
    /// Failed, although the contract's partial rule matched.
    PartialNonMonetary,
    CompensationInDoubt,
}

/// Where the audit log has an event.
#[derive(Debug, Clone, Serialize)]
pub struct Past {
    pub sequence: u64,
    pub timestamp_ms: u64,
    pub event: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Call {
    pub session: String,
    #[serde(flatten)]
    pub intent: Intent,
    pub state: State,
    pub cancel_requested: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_sha256: Option<String>,
    /// The last one is the current one.
    pub resolutions: Vec<Resolution<Decision>>,
    pub events: Vec<Past>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Compensation {
    #[serde(flatten)]
    pub plan: Plan,
    pub state: CompensationState,
    /// The intent was recorded, so the call may have been sent.
    pub dispatched: bool,
    /// What has been reversed, with the operator's supplements.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reversed_minor: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_sha256: Option<String>,
    pub resolutions: Vec<Resolution<CompensationDecision>>,
    pub events: Vec<Past>,
}

/// The effect of one event that follows the rules.
#[derive(Debug)]
pub struct Update {
    change: Change,
    event: String,
}

#[derive(Debug)]
enum Change {
    Lease(u64),
    Call(String, Box<Call>),
    Compensation(String, Box<Compensation>),
}

// shortcut: every journaled call stays in memory, a few hundred bytes each;
// index the log by call once logs hold millions of them.
#[derive(Debug, Default)]
pub struct Ledger {
    epoch: u64,
    calls: BTreeMap<String, Call>,
    compensations: BTreeMap<String, Compensation>,
}

fn refuse<T>(reason: impl Into<String>) -> Result<T, Refused> {
    Err(Refused(reason.into()))
}

/// The name of a state or decision in the journal.
pub fn name_of(value: impl Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(Value::String(name)) => name,
        _ => String::new(),
    }
}

impl Ledger {
    /// The current lease, or 0 before the first.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn call(&self, id: &str) -> Result<&Call, Refused> {
        self.calls.get(id).ok_or_else(|| Refused(format!("there is no journaled call {id:?}")))
    }

    pub fn calls(&self) -> impl Iterator<Item = (&String, &Call)> {
        self.calls.iter()
    }

    pub fn compensation(&self, id: &str) -> Result<&Compensation, Refused> {
        self.compensations
            .get(id)
            .ok_or_else(|| Refused(format!("there is no compensation {id:?}")))
    }

    pub fn compensations(&self) -> impl Iterator<Item = (&String, &Compensation)> {
        self.compensations.iter()
    }

    /// The events that put into doubt what an earlier lease left unfinished.
    pub fn orphans(&self) -> Vec<(String, Event)> {
        let calls = self.calls.iter().filter(|(_, call)| call.is_pending()).map(|(id, call)| {
            (call.session.clone(), Event::RestartInDoubt { call_id: id.clone() })
        });
        let dispatched = self.compensations.iter().filter(|(_, row)| row.awaits_outcome());
        let compensations = dispatched.map(|(id, row)| {
            let call = self.calls.get(&row.plan.call_id);
            let session = call.map(|call| call.session.clone()).unwrap_or_default();
            (session, Event::CompensationRestartInDoubt { compensation_id: id.clone() })
        });
        calls.chain(compensations).collect()
    }

    /// Adds an event of the audit log.
    pub fn apply(
        &mut self,
        session: &str,
        sequence: u64,
        timestamp_ms: u64,
        entry: &Entry,
    ) -> Result<(), Refused> {
        let update = self.check(session, entry)?;
        self.commit(update, sequence, timestamp_ms);
        Ok(())
    }

    /// Records that a checked event is in the audit log.
    pub fn commit(&mut self, update: Update, sequence: u64, timestamp_ms: u64) {
        let past = Past { sequence, timestamp_ms, event: update.event };
        match update.change {
            Change::Lease(epoch) => self.epoch = epoch,
            Change::Call(id, mut call) => {
                call.events.push(past);
                self.calls.insert(id, *call);
            }
            Change::Compensation(id, mut row) => {
                row.events.push(past);
                self.compensations.insert(id, *row);
            }
        }
    }

    /// What an event would change, or why it may not happen.
    pub fn check(&self, session: &str, entry: &Entry) -> Result<Update, Refused> {
        let change = match &entry.event {
            Event::LeaseTaken { .. } if entry.epoch <= self.epoch => {
                return refuse(format!("lease {} is not newer than {}", entry.epoch, self.epoch));
            }
            Event::LeaseTaken { .. } => Change::Lease(entry.epoch),
            _ if entry.epoch != self.epoch => {
                return refuse(format!("lease {} is not the current {}", entry.epoch, self.epoch));
            }
            event => self.change(session, event)?,
        };
        let text = serde_json::to_value(&entry.event).unwrap_or_default();
        let event = text.get("event").and_then(Value::as_str).unwrap_or_default().to_owned();
        Ok(Update { change, event })
    }

    fn change(&self, session: &str, event: &Event) -> Result<Change, Refused> {
        match event {
            Event::LeaseTaken { .. } => refuse("a lease is no event of a call"),
            Event::IntentRecorded { call_id, intent } => {
                if self.calls.contains_key(call_id) {
                    return refuse(format!("the call {call_id:?} is journaled already"));
                }
                if let Some(parent) = &intent.parent_call_id {
                    if self.calls.get(parent).is_none_or(|parent| parent.session != session) {
                        return refuse("parent_call_id is not a call of this session");
                    }
                }
                let call = Call {
                    session: session.into(),
                    intent: intent.clone(),
                    state: State::IntentRecorded,
                    cancel_requested: false,
                    payload_sha256: None,
                    resolutions: Vec::new(),
                    events: Vec::new(),
                };
                Ok(Change::Call(call_id.clone(), call.into()))
            }
            Event::Forwarded { call_id } => {
                self.move_call(call_id, &[State::IntentRecorded], State::Forwarded)
            }
            Event::ResponseObserved { call_id, payload_sha256 } => {
                let mut call = self.pending(call_id, &[State::Forwarded])?;
                call.state = State::ResponseObserved;
                call.payload_sha256 = Some(payload_sha256.clone());
                Ok(Change::Call(call_id.clone(), call.into()))
            }
            Event::CancelRequested { call_id } => {
                let mut call = self.pending(call_id, &[State::IntentRecorded, State::Forwarded])?;
                call.state = State::CancelRequested;
                call.cancel_requested = true;
                Ok(Change::Call(call_id.clone(), call.into()))
            }
            Event::TransportLost { call_id } | Event::RestartInDoubt { call_id } => self.move_call(
                call_id,
                &[State::IntentRecorded, State::Forwarded, State::CancelRequested],
                State::InDoubt,
            ),
            Event::OperatorResolved { call_id, resolution, supersede } => {
                let mut call = self.call(call_id)?.clone();
                if call.state != State::InDoubt {
                    return refuse(format!("the call is {}, not IN_DOUBT", name_of(call.state)));
                }
                let established = resolution.decision != Decision::AcceptedUnknown;
                resolution.check(established, call.resolutions.is_empty() || *supersede)?;
                call.resolutions.push(resolution.clone());
                Ok(Change::Call(call_id.clone(), call.into()))
            }
            Event::CompensationPlanned { compensation_id, plan } => {
                if self.compensations.contains_key(compensation_id) {
                    return refuse("the compensation exists already");
                }
                self.eligible(&plan.call_id)?;
                self.check_unblocked(&plan.call_id, compensation_id)?;
                let row = Compensation {
                    plan: plan.clone(),
                    state: CompensationState::CompensationPlanned,
                    dispatched: false,
                    reversed_minor: None,
                    payload_sha256: None,
                    resolutions: Vec::new(),
                    events: Vec::new(),
                };
                Ok(Change::Compensation(compensation_id.clone(), row.into()))
            }
            Event::CompensationIntentRecorded { compensation_id, request_sha256 } => {
                let mut row = self.runnable(compensation_id)?.clone();
                if row.plan.request_sha256 != *request_sha256 {
                    return refuse("the request differs from the planned one");
                }
                row.dispatched = true;
                Ok(Change::Compensation(compensation_id.clone(), row.into()))
            }
            Event::CompensationForwarded { compensation_id } => Ok(Change::Compensation(
                compensation_id.clone(),
                self.dispatched(compensation_id)?.into(),
            )),
            Event::CompensationResponseObserved { compensation_id, payload_sha256, outcome } => {
                let mut row = self.dispatched(compensation_id)?;
                row.settle(outcome.outcome, outcome.reversed_minor)?;
                row.payload_sha256 = Some(payload_sha256.clone());
                Ok(Change::Compensation(compensation_id.clone(), row.into()))
            }
            Event::CompensationTransportLost { compensation_id }
            | Event::CompensationRestartInDoubt { compensation_id } => {
                let mut row = self.dispatched(compensation_id)?;
                row.state = CompensationState::CompensationInDoubt;
                Ok(Change::Compensation(compensation_id.clone(), row.into()))
            }
            Event::CompensationResolved {
                compensation_id,
                resolution,
                reversed_minor,
                supersede,
            } => {
                let mut row = self.compensation(compensation_id)?.clone();
                row.resolve(resolution, *reversed_minor, *supersede)?;
                Ok(Change::Compensation(compensation_id.clone(), row.into()))
            }
            Event::CompensationAdjusted { compensation_id, amount_minor, note, .. } => {
                check_note(note)?;
                let mut row = self.compensation(compensation_id)?.clone();
                let (CompensationState::CompensationPartial, Some(target), Some(reversed)) =
                    (row.state, &row.plan.target, row.reversed_minor)
                else {
                    return refuse("only a partial compensation of an amount takes a supplement");
                };
                match reversed.checked_add(*amount_minor) {
                    Some(total) if *amount_minor > 0 && total <= target.minor => {
                        row.reversed_minor = Some(total);
                        Ok(Change::Compensation(compensation_id.clone(), row.into()))
                    }
                    _ => refuse("the supplement must be positive and stay within the target"),
                }
            }
        }
    }

    fn pending(&self, id: &str, from: &[State]) -> Result<Call, Refused> {
        let call = self.call(id)?;
        if from.contains(&call.state) {
            return Ok(call.clone());
        }
        refuse(format!("the call {id:?} is already {}", name_of(call.state)))
    }

    fn move_call(&self, id: &str, from: &[State], to: State) -> Result<Change, Refused> {
        let mut call = self.pending(id, from)?;
        call.state = to;
        Ok(Change::Call(id.into(), call.into()))
    }

    /// A call can be compensated only if it is established that it happened.
    pub(crate) fn eligible(&self, id: &str) -> Result<&Call, Refused> {
        let call = self.call(id)?;
        let applied = call.resolutions.last().map(|current| current.decision);
        match call.state {
            State::ResponseObserved => Ok(call),
            State::InDoubt if applied == Some(Decision::ConfirmedApplied) => Ok(call),
            State::InDoubt => refuse("the call is in doubt and not resolved as CONFIRMED_APPLIED"),
            state => refuse(format!("the call is {}", name_of(state))),
        }
    }

    /// A planned compensation that was not sent yet and still may be.
    pub(crate) fn runnable(&self, id: &str) -> Result<&Compensation, Refused> {
        let row = self.compensation(id)?;
        if row.state != CompensationState::CompensationPlanned || row.dispatched {
            return refuse("the compensation was run before; it is never sent again");
        }
        self.eligible(&row.plan.call_id)?;
        self.check_unblocked(&row.plan.call_id, id)?;
        Ok(row)
    }

    fn check_unblocked(&self, call_id: &str, id: &str) -> Result<(), Refused> {
        let blocking = self.compensations.iter().find(|(other, row)| {
            use CompensationState::{CompensationFailed, CompensationPlanned, PartialNonMonetary};
            *other != id
                && row.plan.call_id == call_id
                && match row.state {
                    CompensationPlanned => row.dispatched,
                    state => !matches!(state, CompensationFailed | PartialNonMonetary),
                }
        });
        match blocking {
            Some((other, _)) => {
                refuse(format!("the compensation {other:?} of this call is not failed"))
            }
            None => Ok(()),
        }
    }

    fn dispatched(&self, id: &str) -> Result<Compensation, Refused> {
        let row = self.compensation(id)?;
        if row.awaits_outcome() {
            return Ok(row.clone());
        }
        refuse("the compensation does not wait for an outcome")
    }
}

impl Call {
    pub(crate) fn is_pending(&self) -> bool {
        !matches!(self.state, State::ResponseObserved | State::InDoubt)
    }
}

impl Compensation {
    fn awaits_outcome(&self) -> bool {
        self.state == CompensationState::CompensationPlanned && self.dispatched
    }

    /// The state in the words of a report.
    pub(crate) fn status(&self) -> &'static str {
        let target = self.plan.target.as_ref().map(|target| target.minor);
        match self.state {
            CompensationState::CompensationPlanned if self.dispatched => "DISPATCHED_UNOBSERVED",
            CompensationState::CompensationPlanned => "PLANNED",
            CompensationState::CompensationInDoubt => "IN_DOUBT",
            CompensationState::CompensationComplete => "COMPLETE",
            CompensationState::CompensationPartial if self.reversed_minor == target => {
                "EFFECTIVELY_COMPLETE"
            }
            CompensationState::CompensationPartial => "PARTIAL",
            CompensationState::PartialNonMonetary => "PARTIAL_NON_MONETARY",
            CompensationState::CompensationFailed => "FAILED",
        }
    }

    /// Takes an outcome whose amount fits it.
    fn settle(&mut self, state: CompensationState, reversed: Option<u64>) -> Result<(), Refused> {
        let target = self.plan.target.as_ref().map(|target| target.minor);
        let fits = match (state, target, reversed) {
            (CompensationState::CompensationPlanned, ..) => false,
            (CompensationState::CompensationInDoubt, _, None) => true,
            (CompensationState::CompensationComplete, Some(target), Some(reversed)) => {
                reversed == target
            }
            (CompensationState::CompensationPartial, Some(target), Some(reversed)) => {
                0 < reversed && reversed < target
            }
            (CompensationState::CompensationFailed, Some(_), Some(reversed)) => reversed == 0,
            (CompensationState::PartialNonMonetary, None, None) => self.plan.partial_rule,
            (
                CompensationState::CompensationComplete | CompensationState::CompensationFailed,
                None,
                None,
            ) => true,
            _ => false,
        };
        if !fits {
            return refuse("the outcome does not fit the plan's target");
        }
        self.state = state;
        self.reversed_minor = reversed;
        Ok(())
    }

    fn resolve(
        &mut self,
        resolution: &Resolution<CompensationDecision>,
        reversed: Option<u64>,
        supersede: bool,
    ) -> Result<(), Refused> {
        if self.state != CompensationState::CompensationInDoubt {
            return refuse(format!("the compensation is {}, not in doubt", name_of(self.state)));
        }
        let established = resolution.decision != CompensationDecision::CompAcceptedUnknown;
        resolution.check(established, self.resolutions.is_empty() || supersede)?;
        let target = self.plan.target.as_ref().map(|target| target.minor);
        let (state, reversed) = match (resolution.decision, target, reversed) {
            (CompensationDecision::CompConfirmedPartial, Some(_), Some(_)) => {
                (CompensationState::CompensationPartial, reversed)
            }
            (CompensationDecision::CompConfirmedPartial, Some(_), None) => {
                return refuse("a partial outcome of an amount needs what was reversed");
            }
            (_, _, Some(_)) => return refuse("this decision takes no amount"),
            (CompensationDecision::CompConfirmedPartial, None, None) => {
                (CompensationState::PartialNonMonetary, None)
            }
            (CompensationDecision::CompConfirmedComplete, target, None) => {
                (CompensationState::CompensationComplete, target)
            }
            (CompensationDecision::CompConfirmedFailed, target, None) => {
                (CompensationState::CompensationFailed, target.map(|_| 0))
            }
            (CompensationDecision::CompAcceptedUnknown, _, None) => {
                (CompensationState::CompensationInDoubt, None)
            }
        };
        self.settle(state, reversed)?;
        self.resolutions.push(resolution.clone());
        Ok(())
    }
}

impl<D> Resolution<D> {
    fn check(&self, established: bool, allowed: bool) -> Result<(), Refused> {
        if established && self.evidence.is_none() {
            return refuse("this decision requires evidence");
        }
        if !established && self.evidence.is_some() {
            return refuse("an accepted unknown outcome takes no evidence");
        }
        check_note(&self.note)?;
        if !allowed {
            return refuse("there is a resolution already; a later one must supersede it");
        }
        Ok(())
    }
}

fn check_note(note: &str) -> Result<(), Refused> {
    let control = |character: char| character < ' ' || character == '\u{7f}';
    if note.trim().is_empty() || note.chars().count() > 2000 || note.contains(control) {
        return refuse("the note must have 1 to 2000 characters and no control characters");
    }
    Ok(())
}
