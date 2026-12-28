use crate::merkle::Merkle;
use crate::seal::{Seal, SealKind, SignedSeal};
use agent_os_contracts::{AuditEvent, GENESIS_HASH, sha256_hex};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};

/// One line of the log. The payload is kept as raw text so its hash covers the
/// exact bytes on disk.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub event: AuditEvent,
    pub payload: Box<RawValue>,
}

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("cannot read {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("the signed head is missing")]
    MissingHead,
    #[error("{0} is malformed or not signed by this key")]
    BadSeal(&'static str),
    #[error("event {0} is malformed")]
    MalformedEvent(u64),
    #[error("event {expected} is missing, repeated or out of order (found {found})")]
    WrongSequence { expected: u64, found: u64 },
    #[error("event {0} does not link to the event before it")]
    BrokenChain(u64),
    #[error("the payload of event {0} was changed")]
    PayloadMismatch(u64),
    #[error("log was truncated: {sealed} events were signed, {found} are present")]
    Truncated { sealed: u64, found: u64 },
    #[error("the first {0} events are not the ones that were signed")]
    SealMismatch(u64),
    #[error("{0} bytes follow the last signed event")]
    UnsealedTail(u64),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VerifyReport {
    pub events: u64,
    pub checkpoints: usize,
    pub anchors: usize,
    pub head_hash: String,
    pub merkle_root: String,
}

pub(crate) fn sibling(log: &Path, suffix: &str) -> PathBuf {
    let mut name = log.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

pub(crate) fn event_hash(event: &AuditEvent) -> serde_json::Result<String> {
    Ok(sha256_hex(serde_json::to_string(event)?))
}

pub(crate) struct Scan {
    pub head: Seal,
    pub merkle: Merkle,
    pub checkpoints: usize,
    /// Bytes occupied by the events the head covers.
    pub sealed_bytes: u64,
    pub tail_bytes: u64,
}

fn read_optional(path: &Path) -> Result<Option<String>, VerifyError> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(VerifyError::Io { path: path.to_owned(), source }),
    }
}

/// Checks every event the signed head covers and hands it to `visit`. Bytes
/// after them are only counted: they may be an append in progress.
pub(crate) fn scan(
    log: &Path,
    key: &VerifyingKey,
    anchors: &[SignedSeal],
    mut visit: impl FnMut(&Record),
) -> Result<Scan, VerifyError> {
    // Read in the reverse of the order they are written, so that a log being
    // appended to never looks shorter than its seals.
    let mut seals: Vec<SignedSeal> = Vec::new();
    let stored = read_optional(&sibling(log, ".checkpoints"))?.unwrap_or_default();
    // A line without its newline is a checkpoint that was never finished.
    for line in stored.split_inclusive('\n').filter(|line| line.ends_with('\n')) {
        seals.push(
            SignedSeal::parse(line.trim_end_matches('\n'))
                .ok_or(VerifyError::BadSeal("a checkpoint"))?,
        );
    }
    let checkpoints = seals.len();
    seals.extend_from_slice(anchors);
    let mut expected = Vec::new();
    for seal in &seals {
        let seal =
            seal.open(SealKind::Checkpoint, key).ok_or(VerifyError::BadSeal("a checkpoint"))?;
        expected.push(seal);
    }
    let head = read_optional(&sibling(log, ".head"))?.ok_or(VerifyError::MissingHead)?;
    let head = SignedSeal::parse(&head).ok_or(VerifyError::BadSeal("the head"))?;
    let head = head.open(SealKind::Head, key).ok_or(VerifyError::BadSeal("the head"))?;
    if let Some(later) = expected.iter().find(|c| c.size > head.size) {
        return Err(VerifyError::Truncated { sealed: later.size, found: head.size });
    }
    expected.push(head);
    expected.sort_by_key(|seal| seal.size);
    let mut expected = expected.into_iter().peekable();

    let io = |source| VerifyError::Io { path: log.to_owned(), source };
    let file = File::open(log).map_err(io)?;
    let total_bytes = file.metadata().map_err(io)?.len();
    let mut reader = BufReader::new(file);
    let mut merkle = Merkle::default();
    let mut previous = GENESIS_HASH.to_owned();
    let mut sealed_bytes = 0u64;
    let mut line = String::new();
    for sequence in 0..=head.size {
        while let Some(seal) = expected.next_if(|seal| seal.size == sequence) {
            if seal.head_hash != previous || seal.merkle_root != merkle.root() {
                return Err(VerifyError::SealMismatch(sequence));
            }
        }
        if sequence == head.size {
            break;
        }
        line.clear();
        let read = reader.read_line(&mut line).map_err(|e| match e.kind() {
            io::ErrorKind::InvalidData => VerifyError::MalformedEvent(sequence),
            _ => io(e),
        })?;
        if !line.ends_with('\n') {
            return Err(VerifyError::Truncated { sealed: head.size, found: sequence });
        }
        sealed_bytes += read as u64;
        let malformed = || VerifyError::MalformedEvent(sequence);
        let text = line.trim_end_matches('\n');
        let record: Record = serde_json::from_str(text).map_err(|_| malformed())?;
        // One event has exactly one spelling, so edits that parse to the same
        // record are caught as well.
        if serde_json::to_string(&record).map_err(|_| malformed())? != text {
            return Err(malformed());
        }
        if record.event.sequence != sequence {
            let found = record.event.sequence;
            return Err(VerifyError::WrongSequence { expected: sequence, found });
        }
        if record.event.previous_hash != previous {
            return Err(VerifyError::BrokenChain(sequence));
        }
        if record.event.payload_hash != sha256_hex(record.payload.get()) {
            return Err(VerifyError::PayloadMismatch(sequence));
        }
        previous = event_hash(&record.event).map_err(|_| malformed())?;
        merkle.push(previous.as_bytes());
        visit(&record);
    }
    Ok(Scan {
        head: head.clone(),
        merkle,
        checkpoints,
        sealed_bytes,
        tail_bytes: total_bytes.saturating_sub(sealed_bytes),
    })
}

/// Verifies a log that is not being written to. `anchors` are checkpoints kept
/// outside the machine; they detect a rollback of every local file.
pub fn verify_log(
    log: &Path,
    key: &VerifyingKey,
    anchors: &[SignedSeal],
) -> Result<VerifyReport, VerifyError> {
    let scan = scan(log, key, anchors, |_| {})?;
    if scan.tail_bytes > 0 {
        return Err(VerifyError::UnsealedTail(scan.tail_bytes));
    }
    Ok(VerifyReport {
        events: scan.head.size,
        checkpoints: scan.checkpoints,
        anchors: anchors.len(),
        head_hash: scan.head.head_hash,
        merkle_root: scan.head.merkle_root,
    })
}

/// Verified records of a log that may still be in use.
pub fn read_sealed_records(
    log: &Path,
    key: &VerifyingKey,
    visit: impl FnMut(&Record),
) -> Result<(), VerifyError> {
    scan(log, key, &[], visit).map(|_| ())
}
