//! The journal of forwarded tool calls: what was about to be sent, what came
//! back, and what is in doubt after a crash.
//!
//! A port of REWIND (<https://github.com/Marouane2005/rewind>, Apache-2.0).
//! This crate has the rules and no log: the gateway appends the events to the
//! audit log and keeps the [`Ledger`] they add up to.

mod compensation;
mod contract;
mod document;
mod fence;
mod journal;
pub mod logic;
pub mod path;
mod report;

pub use compensation::{Prepared, Source, classify, prepare, prepare_run, sha256};
pub use contract::{Contract, Metadata, Trust};
pub use document::MAX_BYTES;
pub use fence::Fence;
pub use journal::{
    Amount, Call, Compensation, CompensationDecision, CompensationState, Decision, Entry, Event,
    Evidence, Intent, Ledger, Outcome, Past, Plan, Resolution, State, Update, name_of,
};
pub use report::{in_doubt, report, unfinished};

/// Why something is not allowed, for the operator or the client.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Refused(pub String);

/// A new id for a call or a compensation.
pub fn new_id() -> Result<String, Refused> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|error| Refused(format!("no random numbers: {error}")))?;
    Ok(hex::encode(id))
}
