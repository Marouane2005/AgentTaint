use crate::journal::{Entry, SUFFIX, Stored};
use crate::merkle::Merkle;
use crate::seal::{Seal, SealKind, SignedSeal};
use agent_os_contracts::{
    AuditEvent, ContractVersion, EventKind, GENESIS_HASH, VersionError, canonical_json, sha256_hex,
};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, value::RawValue};
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};

/// One line of the log. The payload is kept as raw text so its hash covers the
/// exact bytes on disk.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub event: AuditEvent,
    pub payload: Box<RawValue>,
}

impl Record {
    /// The record that follows one with the hash `previous_hash`.
    pub fn following(
        sequence: u64,
        previous_hash: &str,
        session_id: &str,
        kind: EventKind,
        payload: &Value,
        decision_id: Option<&str>,
        timestamp_ms: u64,
    ) -> serde_json::Result<Self> {
        let payload = RawValue::from_string(canonical_json(payload))?;
        let event = AuditEvent {
            contract_version: ContractVersion::CURRENT,
            sequence,
            session_id: session_id.to_owned(),
            kind,
            payload_hash: sha256_hex(payload.get()),
            previous_hash: previous_hash.to_owned(),
            timestamp_ms,
            decision_id: decision_id.map(str::to_owned),
        };
        Ok(Self { event, payload })
    }

    /// What the next event links to.
    pub fn hash(&self) -> serde_json::Result<String> {
        event_hash(&self.event)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("cannot read {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("the signed head is missing")]
    MissingHead,
    #[error("{0} is malformed or not signed by this key")]
    BadSeal(&'static str),
    /// Not signed, so this may also be the work of whoever changed the log.
    #[error("the log cannot be read, or was changed: {0}")]
    Version(VersionError),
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

/// Whether a log was never written to. A log that lost its events still has a
/// signed head.
pub fn is_fresh(log: &Path) -> bool {
    std::fs::metadata(log).map_or(true, |file| file.len() == 0)
        && [".head", ".checkpoints", SUFFIX].iter().all(|suffix| !sibling(log, suffix).exists())
}

pub(crate) fn event_hash(event: &AuditEvent) -> serde_json::Result<String> {
    Ok(sha256_hex(serde_json::to_string(event)?))
}

/// How far a log was read, and what it looked like up to there.
#[derive(Clone)]
pub(crate) struct Position {
    size: u64,
    previous: String,
    pub merkle: Merkle,
    /// Bytes occupied by the events read.
    pub bytes: u64,
}

impl Default for Position {
    fn default() -> Self {
        Self { size: 0, previous: GENESIS_HASH.to_owned(), merkle: Merkle::default(), bytes: 0 }
    }
}

pub(crate) struct Scan {
    pub head: Seal,
    pub checkpoints: usize,
    /// The end of the events the head covers.
    pub position: Position,
    pub tail_bytes: u64,
    /// Set if some of the events are only there.
    pub journal: Option<Entry>,
}

impl Scan {
    fn report(&self, anchors: usize) -> VerifyReport {
        VerifyReport {
            events: self.head.size,
            checkpoints: self.checkpoints,
            anchors,
            head_hash: self.head.head_hash.clone(),
            merkle_root: self.head.merkle_root.clone(),
        }
    }
}

fn read_optional(path: &Path) -> Result<Option<String>, VerifyError> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(VerifyError::Io { path: path.to_owned(), source }),
    }
}

/// Reads a stored seal. One of another major version is told apart from one that
/// was changed.
fn parse_seal(text: &str, name: &'static str) -> Result<SignedSeal, VerifyError> {
    SignedSeal::parse(text).ok_or_else(|| {
        let seal: Value = serde_json::from_str(text).unwrap_or_default();
        let version = seal.pointer("/seal/contract_version").and_then(Value::as_str);
        match version.map(str::parse::<ContractVersion>) {
            Some(Err(error @ VersionError::UnsupportedMajor(_))) => VerifyError::Version(error),
            _ => VerifyError::BadSeal(name),
        }
    })
}

/// Checks every event from `start` to the signed head and hands it to `visit`.
/// Bytes after them are only counted: they may be an append in progress.
/// `stored` is looked up after the checkpoints were read.
pub(crate) fn scan(
    log: &Path,
    stored: impl FnOnce(&Path) -> io::Result<Stored>,
    key: &VerifyingKey,
    anchors: &[SignedSeal],
    start: Position,
    mut visit: impl FnMut(&Record),
) -> Result<Scan, VerifyError> {
    // Read in the reverse of the order they are written, so that a log being
    // appended to never looks shorter than its seals.
    let mut seals: Vec<SignedSeal> = Vec::new();
    let lines = read_optional(&sibling(log, ".checkpoints"))?.unwrap_or_default();
    // A line without its newline is a checkpoint that was never finished.
    for line in lines.split_inclusive('\n').filter(|line| line.ends_with('\n')) {
        seals.push(parse_seal(line.trim_end_matches('\n'), "a checkpoint")?);
    }
    let checkpoints = seals.len();
    seals.extend_from_slice(anchors);
    let mut expected = Vec::new();
    for seal in &seals {
        let seal =
            seal.open(SealKind::Checkpoint, key).ok_or(VerifyError::BadSeal("a checkpoint"))?;
        expected.push(seal);
    }
    let stored = stored(log).map_err(|source| match source.kind() {
        io::ErrorKind::NotFound => VerifyError::MissingHead,
        _ => VerifyError::Io { path: sibling(log, ".head"), source },
    })?;
    let head = parse_seal(&stored.head, "the head")?;
    let head = head.open(SealKind::Head, key).ok_or(VerifyError::BadSeal("the head"))?;
    if let Some(later) = expected.iter().find(|c| c.size > head.size) {
        return Err(VerifyError::Truncated { sealed: later.size, found: head.size });
    }
    if head.size < start.size {
        return Err(VerifyError::Truncated { sealed: start.size, found: head.size });
    }
    expected.push(head);
    // Seals over less than what was read before were checked back then.
    expected.retain(|seal| seal.size >= start.size);
    expected.sort_by_key(|seal| seal.size);
    let mut expected = expected.into_iter().peekable();

    let io = |source| VerifyError::Io { path: log.to_owned(), source };
    let total_bytes = std::fs::metadata(log).map_err(io)?.len();
    let Position { size, mut previous, mut merkle, mut bytes } = start;
    let mut reader = BufReader::new(stored.read_from(bytes).map_err(io)?);
    let mut line = String::new();
    for sequence in size..=head.size {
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
        bytes += read as u64;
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
        checkpoints,
        tail_bytes: total_bytes.saturating_sub(bytes),
        position: Position { size: head.size, previous, merkle, bytes },
        journal: stored.journal,
    })
}

/// Verifies a log that is not being written to. `anchors` are checkpoints kept
/// outside the machine; they detect a rollback of every local file.
pub fn verify_log(
    log: &Path,
    key: &VerifyingKey,
    anchors: &[SignedSeal],
) -> Result<VerifyReport, VerifyError> {
    let scan = scan(log, Stored::open, key, anchors, Position::default(), |_| {})?;
    if scan.tail_bytes > 0 {
        return Err(VerifyError::UnsealedTail(scan.tail_bytes));
    }
    Ok(scan.report(anchors.len()))
}

/// Follows a log that may still be written to. Everything it hands out was
/// verified first. Changes to records it already read are only found by a new
/// reader.
#[derive(Clone)]
pub struct LogReader {
    log: PathBuf,
    key: VerifyingKey,
    position: Position,
}

impl LogReader {
    pub fn new(log: &Path, key: VerifyingKey) -> Self {
        Self { log: log.to_owned(), key, position: Position::default() }
    }

    /// Whether no record was handed out yet.
    pub fn is_unread(&self) -> bool {
        self.position.size == 0
    }

    /// Bytes of the log up to the signed head, as far as it was read.
    pub fn sealed_bytes(&self) -> u64 {
        self.position.bytes
    }

    /// Verifies and visits the records added since the last call.
    pub fn read_new(&mut self, visit: impl FnMut(&Record)) -> Result<VerifyReport, VerifyError> {
        let scan = scan(&self.log, Stored::open, &self.key, &[], self.position.clone(), visit)?;
        let report = scan.report(0);
        self.position = scan.position;
        Ok(report)
    }
}
