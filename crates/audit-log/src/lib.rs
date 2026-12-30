//! Tamper-evident audit log.
//!
//! These files make up a log that is not in use:
//! - `<log>`: one JSON record per line, each event linked to the previous one.
//! - `<log>.head`: the signed length and hashes of the log, replaced after
//!   every append. It is what makes cutting off the tail detectable.
//! - `<log>.checkpoints`: signed Merkle roots at regular intervals. A copy kept
//!   elsewhere also detects a rollback of all files.
//! - `<log>.anchors`: receipts of the parties outside that have a checkpoint,
//!   if there are any. See [`Anchor`].
//!
//! While it is written to, `<log>.journal` has the latest appends as well. They
//! are on disk there before they are in the others.
//!
//! What a payload says can be protected with a [`Keyring`] before it is appended.

mod anchor;
mod approval;
mod journal;
mod keys;
mod merkle;
mod privacy;
mod seal;
mod store;
mod timestamp;
mod verify;

pub use anchor::{Anchor, Receipt, Witness, parse_receipts};
pub use approval::{
    ApprovalError, ApprovalLedger, open_statement, sign_approval, sign_denial, sign_statement,
    sign_stop,
};
pub use ed25519_dalek::{SigningKey, VerifyingKey};
pub use journal::Stored;
pub use keys::{KeyError, generate_key_pair, read_signing_key, read_verifying_key};
pub use privacy::{HASHED, Keyring, Mode, Place, PrivacyError, protection, reveal, show, unseal};
pub use seal::{Seal, SealKind, SignedSeal};
pub use store::{AuditLog, OpenError};
pub use timestamp::{Authority, Stamp, StampError, Timestamps, request};
pub use verify::{
    AnchorReport, Coverage, LogReader, Outside, Record, VerifyError, VerifyReport, is_fresh,
    verify_anchored, verify_log,
};
