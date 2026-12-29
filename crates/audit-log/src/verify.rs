use crate::anchor::{Receipt, Witness, parse_held, parse_receipts};
use crate::journal::{Entry, SUFFIX, Stored};
use crate::merkle::Merkle;
use crate::seal::{Seal, SealKind, SignedSeal};
use crate::timestamp::{Authority, CLOCK_SKEW_MS, Timestamps};
use agent_os_contracts::{
    AuditEvent, ContractVersion, EventKind, GENESIS_HASH, VersionError, canonical_json, sha256_hex,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, value::RawValue};
use std::collections::{BTreeSet, HashMap, HashSet};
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
    #[error("line {0} of the receipts is malformed")]
    MalformedReceipt(usize),
    #[error("a checkpoint over {0} events was anchored, but is missing")]
    MissingCheckpoint(u64),
    #[error("a receipt says that the witness has a checkpoint over {0} events, but it has not")]
    NotWitnessed(u64),
    #[error("no checkpoint is anchored with {0:?}")]
    NothingAnchored(&'static str),
    #[error(
        "the log went on after {size} events, but that checkpoint is not anchored with {anchor:?}"
    )]
    NotAnchored { anchor: &'static str, size: u64 },
    #[error("the timestamp for the first {size} events does not count: {why}")]
    BadStamp { size: u64, why: String },
    #[error(
        "a checkpoint over {size} events claims to be from {made_ms} ms, but was stamped at {stamped}"
    )]
    WrongTime { size: u64, made_ms: u64, stamped: String },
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
        && [".head", ".checkpoints", ".anchors", SUFFIX]
            .iter()
            .all(|suffix| !sibling(log, suffix).exists())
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
    /// Those stored with the log.
    pub checkpoints: Vec<SignedSeal>,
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
            checkpoints: self.checkpoints.len(),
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

/// Why `text` cannot be read: `otherwise`, unless it says at `version` that it is
/// of another major version.
pub(crate) fn unreadable(text: &str, version: &str, otherwise: VerifyError) -> VerifyError {
    let value: Value = serde_json::from_str(text).unwrap_or_default();
    let version = value.pointer(version).and_then(Value::as_str);
    match version.map(str::parse::<ContractVersion>) {
        Some(Err(error @ VersionError::UnsupportedMajor(_))) => VerifyError::Version(error),
        _ => otherwise,
    }
}

pub(crate) const SEAL_VERSION: &str = "/seal/contract_version";

/// Reads a stored seal. One of another major version is told apart from one that
/// was changed.
fn parse_seal(text: &str, name: &'static str) -> Result<SignedSeal, VerifyError> {
    SignedSeal::parse(text)
        .ok_or_else(|| unreadable(text, SEAL_VERSION, VerifyError::BadSeal(name)))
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
    let mut checkpoints: Vec<SignedSeal> = Vec::new();
    let lines = read_optional(&sibling(log, ".checkpoints"))?.unwrap_or_default();
    // A line without its newline is a checkpoint that was never finished.
    for line in lines.split_inclusive('\n').filter(|line| line.ends_with('\n')) {
        checkpoints.push(parse_seal(line.trim_end_matches('\n'), "a checkpoint")?);
    }
    let open = |seal| {
        SignedSeal::open(seal, SealKind::Checkpoint, key)
            .ok_or(VerifyError::BadSeal("a checkpoint"))
    };
    let mut expected =
        checkpoints.iter().chain(anchors).map(open).collect::<Result<Vec<_>, _>>()?;
    let stored = stored(log).map_err(|source| match source.kind() {
        io::ErrorKind::NotFound => VerifyError::MissingHead,
        _ => VerifyError::Io { path: sibling(log, ".head"), source },
    })?;
    // Those that did not get to their file before the machine went down.
    let journal = stored.journal.as_ref().map_or("", |journal| &journal.checkpoints);
    let mut late = Vec::new();
    for line in journal.split_inclusive('\n').filter(|line| !lines.contains(*line)) {
        late.push(parse_seal(line.trim_end_matches('\n'), "a checkpoint")?);
    }
    for seal in &late {
        expected.push(open(seal)?);
    }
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
    let head = head.clone();
    checkpoints.append(&mut late);
    Ok(Scan {
        checkpoints,
        tail_bytes: total_bytes.saturating_sub(bytes),
        position: Position { size: head.size, previous, merkle, bytes },
        journal: stored.journal,
        head,
    })
}

/// The receipts next to a log, after checking that nothing they are for is gone.
pub(crate) fn read_receipts(
    log: &Path,
    checkpoints: &[SignedSeal],
) -> Result<Vec<(Receipt, SignedSeal)>, VerifyError> {
    let text = read_optional(&sibling(log, ".anchors"))?.unwrap_or_default();
    let known: HashMap<_, _> =
        checkpoints.iter().filter_map(|seal| Some((seal.digest().ok()?, seal))).collect();
    let mut receipts = Vec::new();
    for (at, receipt) in parse_receipts(&text)?.into_iter().enumerate() {
        match known.get(&receipt.checkpoint) {
            None => return Err(VerifyError::MissingCheckpoint(receipt.size)),
            Some(seal) if seal.seal.size != receipt.size => {
                return Err(VerifyError::MalformedReceipt(at + 1));
            }
            Some(seal) => receipts.push((receipt, (*seal).clone())),
        }
    }
    Ok(receipts)
}

/// Compares what a witness holds with the checkpoints here and the receipts it
/// gave. A checkpoint is stored here before anybody else gets it.
pub(crate) fn check_witness(
    name: &str,
    held: &[SignedSeal],
    checkpoints: &[SignedSeal],
    receipts: &[(Receipt, SignedSeal)],
) -> Result<HashSet<String>, VerifyError> {
    let known: HashSet<_> = checkpoints.iter().filter_map(|seal| seal.digest().ok()).collect();
    let mut all = HashSet::new();
    for seal in held {
        let digest = seal.digest().ok().filter(|digest| known.contains(digest));
        all.insert(digest.ok_or(VerifyError::MissingCheckpoint(seal.seal.size))?);
    }
    match receipts.iter().find(|(r, _)| r.anchor == name && !all.contains(&r.checkpoint)) {
        Some((receipt, _)) => Err(VerifyError::NotWitnessed(receipt.size)),
        None => Ok(all),
    }
}

fn scan_whole(
    log: &Path,
    key: &VerifyingKey,
    anchors: &[SignedSeal],
) -> Result<(Scan, Vec<(Receipt, SignedSeal)>), VerifyError> {
    let scan = scan(log, Stored::open, key, anchors, Position::default(), |_| {})?;
    if scan.tail_bytes > 0 {
        return Err(VerifyError::UnsealedTail(scan.tail_bytes));
    }
    let receipts = read_receipts(log, &scan.checkpoints)?;
    Ok((scan, receipts))
}

/// Verifies a log that is not being written to. `anchors` are checkpoints kept
/// outside the machine; they detect a rollback of every local file.
pub fn verify_log(
    log: &Path,
    key: &VerifyingKey,
    anchors: &[SignedSeal],
) -> Result<VerifyReport, VerifyError> {
    Ok(scan_whole(log, key, anchors)?.0.report(anchors.len()))
}

/// What is known from outside about the anchors of a log.
pub struct Outside {
    /// What the witness has, as whoever controls it handed it over.
    pub witness: Option<String>,
    pub authority: Option<Authority>,
    /// How long after a checkpoint its timestamp may be made. A history written
    /// anew gets its timestamps late.
    pub max_delay_ms: u64,
}

/// What an anchor vouches for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coverage {
    pub anchor: &'static str,
    pub checkpoints: usize,
    /// How many events the last of them covers. What follows can still be
    /// changed by whoever has the log key.
    pub events: u64,
    /// The time of the last timestamp, as the authority wrote it.
    pub stamped: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorReport {
    pub log: VerifyReport,
    pub anchors: Vec<Coverage>,
    /// Anchors that there are receipts of, but nothing to check them with.
    pub unchecked: BTreeSet<String>,
}

/// Every checkpoint has to be anchored from the first one that is. Only the
/// last may still wait: the gateway adds nothing after it until it is.
fn coverage(
    anchor: &'static str,
    scan: &Scan,
    anchored: &HashSet<String>,
) -> Result<Coverage, VerifyError> {
    let mut checkpoints: Vec<_> = scan.checkpoints.iter().collect();
    checkpoints.sort_by_key(|seal| seal.seal.size);
    let (mut count, mut events) = (0, 0);
    for seal in checkpoints {
        let size = seal.seal.size;
        if seal.digest().is_ok_and(|digest| anchored.contains(&digest)) {
            (count, events) = (count + 1, size);
        } else if count > 0 && size < scan.head.size {
            return Err(VerifyError::NotAnchored { anchor, size });
        }
    }
    if count == 0 && scan.head.size > 0 {
        return Err(VerifyError::NothingAnchored(anchor));
    }
    Ok(Coverage { anchor, checkpoints: count, events, stamped: None })
}

/// [`verify_log`], and that its anchors agree with it.
pub fn verify_anchored(
    log: &Path,
    key: &VerifyingKey,
    anchors: &[SignedSeal],
    outside: &Outside,
) -> Result<AnchorReport, VerifyError> {
    let held = outside.witness.as_deref().map(|text| parse_held(text, key)).transpose()?;
    let known = [anchors, held.as_deref().unwrap_or_default()].concat();
    let (scan, receipts) = scan_whole(log, key, &known)?;
    let mut unchecked: BTreeSet<_> = receipts.iter().map(|(r, _)| r.anchor.clone()).collect();
    let mut found = Vec::new();
    if let Some(held) = &held {
        let held = check_witness(Witness::NAME, held, &scan.checkpoints, &receipts)?;
        found.push(coverage(Witness::NAME, &scan, &held)?);
        unchecked.remove(Witness::NAME);
    }
    if let Some(authority) = &outside.authority {
        let mut anchored = HashSet::new();
        let mut last = None;
        for (receipt, seal) in receipts.iter().filter(|(r, _)| r.anchor == Timestamps::NAME) {
            let (size, made_ms) = (receipt.size, seal.seal.timestamp_ms);
            let bad = |why: String| VerifyError::BadStamp { size, why };
            let proof = receipt.proof.as_deref().unwrap_or_default();
            let token = STANDARD.decode(proof).map_err(|e| bad(e.to_string()))?;
            let digest = hex::decode(&receipt.checkpoint).map_err(|e| bad(e.to_string()))?;
            let stamp = authority.verify(&token, &digest).map_err(|e| bad(e.to_string()))?;
            let is_early = stamp.time_ms.saturating_add(CLOCK_SKEW_MS) < made_ms;
            if is_early || stamp.time_ms > made_ms.saturating_add(outside.max_delay_ms) {
                return Err(VerifyError::WrongTime { size, made_ms, stamped: stamp.time });
            }
            last = last.max(Some((stamp.time_ms, stamp.time)));
            anchored.insert(receipt.checkpoint.clone());
        }
        let stamped = last.map(|(_, time)| time);
        found.push(Coverage { stamped, ..coverage(Timestamps::NAME, &scan, &anchored)? });
        unchecked.remove(Timestamps::NAME);
    }
    Ok(AnchorReport { log: scan.report(anchors.len()), anchors: found, unchecked })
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
