use crate::anchor::{Anchor, Receipt, parse_held};
use crate::merkle::Merkle;
use crate::seal::{Seal, SealKind, SignedSeal};
use crate::verify::{
    Position, Record, VerifyError, check_witness, is_fresh, read_receipts, scan, sibling,
};
use agent_os_contracts::{
    AuditError, AuditEvent, AuditSink, ContractVersion, EventKind, GENESIS_HASH, sha256_hex,
};
use ed25519_dalek::SigningKey;
use fs4::fs_std::FileExt;
use serde::Serialize;
use serde_json::{Value, json};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("another process is writing to this log")]
    Locked,
    /// The existing log fails verification. Appending would bury the evidence.
    #[error("refusing to append to a log that does not verify: {0}")]
    Tampered(#[from] VerifyError),
    #[error("cannot open the log: {0}")]
    Io(#[from] io::Error),
    #[error(transparent)]
    Append(#[from] AuditError),
}

/// How long an anchor that failed is left alone, so that refusing is quick.
const RETRY_MS: u64 = 5_000;

struct Link {
    anchor: Box<dyn Anchor>,
    /// It does not have the last checkpoint yet.
    is_waiting: bool,
}

/// The single writer of a log.
pub struct AuditLog {
    file: File,
    path: PathBuf,
    key: SigningKey,
    checkpoint_every: u64,
    size: u64,
    head_hash: String,
    merkle: Merkle,
    /// A write failed part-way, so what is on disk is unknown until the log is
    /// opened again.
    failed: bool,
    /// Nothing is added to the log as long as one of them waits.
    anchors: Vec<Link>,
    last_checkpoint: Option<SignedSeal>,
    /// When an anchor failed last, and how.
    refused: Option<(u64, String)>,
}

fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

fn sync_directory(path: &Path) -> io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    File::open(parent)?.sync_all()
}

fn append_line(path: &Path, value: &impl Serialize) -> io::Result<()> {
    let mut file = options().append(true).open(path)?;
    file.write_all(format!("{}\n", serde_json::to_string(value)?).as_bytes())?;
    file.sync_data()?;
    sync_directory(path)
}

/// Removes what an interrupted write left after the last newline.
fn drop_unfinished_line(path: &Path) -> io::Result<()> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let complete = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |at| at + 1);
    if complete < bytes.len() {
        let file = OpenOptions::new().write(true).open(path)?;
        file.set_len(complete as u64)?;
        file.sync_all()?;
    }
    Ok(())
}

impl AuditLog {
    /// Opens or creates a log, verifies all of it and passes every record to
    /// `visit`. A checkpoint is written every `checkpoint_every` events.
    ///
    /// Bytes after the signed head belong to an append that never completed,
    /// so nothing was released on their strength. They are moved to a side
    /// file and the recovery itself is recorded.
    pub fn open(
        path: &Path,
        key: SigningKey,
        checkpoint_every: u64,
        now_ms: u64,
        visit: impl FnMut(&Record),
    ) -> Result<Self, OpenError> {
        Self::open_anchored(path, key, checkpoint_every, now_ms, Vec::new(), visit)
    }

    /// [`Self::open`] for a log whose checkpoints go to `anchors`. What is in
    /// it already is anchored first, and a log that does not agree with what
    /// they hold is refused.
    ///
    /// From then on, an append fails as long as an anchor does not have the
    /// last checkpoint. It is asked again with the next append.
    pub fn open_anchored(
        path: &Path,
        key: SigningKey,
        checkpoint_every: u64,
        now_ms: u64,
        anchors: Vec<Box<dyn Anchor>>,
        visit: impl FnMut(&Record),
    ) -> Result<Self, OpenError> {
        let mut file = options().read(true).append(true).open(path)?;
        if !FileExt::try_lock_exclusive(&file)? {
            return Err(OpenError::Locked);
        }
        let mut log = Self {
            path: path.to_owned(),
            key,
            checkpoint_every: checkpoint_every.max(1),
            size: 0,
            head_hash: GENESIS_HASH.to_owned(),
            merkle: Merkle::default(),
            failed: false,
            anchors: Vec::new(),
            last_checkpoint: None,
            refused: None,
            file: file.try_clone()?,
        };
        let public = log.key.verifying_key();
        let mut held = Vec::new();
        for anchor in &anchors {
            if let Some(text) = anchor.held()? {
                held.push((anchor.name(), parse_held(&text, &public)?));
            }
        }
        let all_held: Vec<_> = held.iter().flat_map(|(_, seals)| seals).cloned().collect();
        let links = |is_waiting: &dyn Fn(&str) -> bool| {
            let link =
                |anchor: Box<dyn Anchor>| Link { is_waiting: is_waiting(anchor.name()), anchor };
            anchors.into_iter().map(link).collect()
        };
        if is_fresh(path) {
            if let Some(sealed) = all_held.iter().map(|seal| seal.seal.size).max() {
                return Err(VerifyError::Truncated { sealed, found: 0 }.into());
            }
            log.anchors = links(&|_| false);
            log.write_head(now_ms)?;
            return Ok(log);
        }
        drop_unfinished_line(&sibling(path, ".checkpoints"))?;
        drop_unfinished_line(&sibling(path, ".anchors"))?;
        let scan = scan(path, &public, &all_held, Position::default(), visit)?;
        let receipts = read_receipts(path, &scan.checkpoints)?;
        for (name, held) in &held {
            check_witness(name, held, &scan.checkpoints, &receipts)?;
        }
        log.size = scan.head.size;
        log.head_hash = scan.head.head_hash;
        log.merkle = scan.position.merkle;
        let sealed_bytes = scan.position.bytes;
        log.last_checkpoint = scan.checkpoints.last().cloned();
        // An older checkpoint is covered by the next one.
        let current = log.last_checkpoint.as_ref().filter(|last| last.seal.size == log.size);
        log.anchors = links(&|name| {
            let has = |(receipt, seal): &(Receipt, SignedSeal)| {
                receipt.anchor == name && Some(seal) == current
            };
            current.is_some() && !receipts.iter().any(has)
        });
        // Before anything is moved: the recovery below has to be recorded.
        log.settle(now_ms)?;
        if scan.tail_bytes > 0 {
            let mut tail = Vec::new();
            file.seek(SeekFrom::Start(sealed_bytes))?;
            file.read_to_end(&mut tail)?;
            let kept = sibling(path, &format!(".discarded-{}-{now_ms}", log.size));
            let mut side = options().write(true).create_new(true).open(&kept)?;
            side.write_all(&tail)?;
            side.sync_all()?;
            file.set_len(sealed_bytes)?;
            file.sync_all()?;
            let payload = json!({ "bytes": tail.len(), "sha256": sha256_hex(&tail) });
            log.append("", EventKind::LogRecovered, &payload, None, now_ms)?;
        }
        let covered = log.last_checkpoint.as_ref().map_or(0, |last| last.seal.size);
        if !log.anchors.is_empty() && covered < log.size {
            log.checkpoint(now_ms)?;
        }
        Ok(log)
    }

    /// Signs a checkpoint over the current log, stores and anchors it, and
    /// returns it so that a copy can be kept outside this machine.
    pub fn checkpoint(&mut self, now_ms: u64) -> Result<SignedSeal, AuditError> {
        self.settle(now_ms)?;
        let seal = self.guarded(|log| {
            let seal = log.seal(SealKind::Checkpoint, now_ms)?;
            append_line(&sibling(&log.path, ".checkpoints"), &seal)?;
            Ok(seal)
        })?;
        self.last_checkpoint = Some(seal.clone());
        self.anchors.iter_mut().for_each(|link| link.is_waiting = true);
        self.settle(now_ms)?;
        Ok(seal)
    }

    /// Gives the last checkpoint to every anchor that does not have it.
    fn settle(&mut self, now_ms: u64) -> Result<(), AuditError> {
        let Some(last) = self.last_checkpoint.clone() else { return Ok(()) };
        for index in 0..self.anchors.len() {
            // After a failed write, what was stored is unknown.
            self.guarded(|_| Ok(()))?;
            let link = self.anchors.get_mut(index).filter(|link| link.is_waiting);
            let Some(Link { anchor, .. }) = link else { continue };
            if let Some((at, why)) = &self.refused {
                if now_ms.abs_diff(*at) < RETRY_MS {
                    return Err(AuditError(why.clone()));
                }
            }
            let name = anchor.name();
            let failed = |e: io::Error| AuditError(format!("no anchor in {name:?}: {e}"));
            let line = serde_json::to_string(&last).map_err(|e| failed(e.into()))?;
            let proof = anchor.submit(&line, now_ms).map_err(|e| {
                let error = failed(e);
                self.refused = Some((now_ms, error.0.clone()));
                error
            })?;
            let receipt = Receipt {
                contract_version: ContractVersion::CURRENT,
                anchor: name.to_owned(),
                size: last.seal.size,
                checkpoint: sha256_hex(&line),
                proof,
            };
            self.guarded(|log| append_line(&sibling(&log.path, ".anchors"), &receipt))?;
            self.refused = None;
            if let Some(link) = self.anchors.get_mut(index) {
                link.is_waiting = false;
            }
        }
        Ok(())
    }

    fn seal(&self, kind: SealKind, timestamp_ms: u64) -> serde_json::Result<SignedSeal> {
        let seal = Seal {
            contract_version: ContractVersion::CURRENT,
            kind,
            size: self.size,
            head_hash: self.head_hash.clone(),
            merkle_root: self.merkle.root(),
            timestamp_ms,
        };
        SignedSeal::sign(seal, &self.key)
    }

    /// Replaces the head atomically: after a crash either the old or the new
    /// one is there, never a mixture.
    fn write_head(&self, now_ms: u64) -> io::Result<()> {
        let path = sibling(&self.path, ".head");
        let temporary = sibling(&self.path, ".head.tmp");
        let mut file = options().write(true).truncate(true).open(&temporary)?;
        file.write_all(serde_json::to_string(&self.seal(SealKind::Head, now_ms)?)?.as_bytes())?;
        file.sync_data()?;
        std::fs::rename(&temporary, &path)?;
        sync_directory(&path)
    }

    fn guarded<T>(
        &mut self,
        write: impl FnOnce(&mut Self) -> io::Result<T>,
    ) -> Result<T, AuditError> {
        if self.failed {
            return Err(AuditError("an earlier write failed; reopen the log".into()));
        }
        write(self).map_err(|e| {
            self.failed = true;
            AuditError(e.to_string())
        })
    }
}

impl AuditSink for AuditLog {
    fn append(
        &mut self,
        session_id: &str,
        kind: EventKind,
        payload: &Value,
        decision_id: Option<&str>,
        timestamp_ms: u64,
    ) -> Result<AuditEvent, AuditError> {
        self.settle(timestamp_ms)?;
        let event = self.guarded(|log| {
            let record = Record::following(
                log.size,
                &log.head_hash,
                session_id,
                kind,
                payload,
                decision_id,
                timestamp_ms,
            )?;
            log.file.write_all(format!("{}\n", serde_json::to_string(&record)?).as_bytes())?;
            log.file.sync_data()?;
            log.head_hash = record.hash()?;
            log.merkle.push(log.head_hash.as_bytes());
            log.size += 1;
            log.write_head(timestamp_ms)?;
            Ok(record.event)
        })?;
        if self.size % self.checkpoint_every == 0 {
            self.checkpoint(timestamp_ms)?;
        }
        Ok(event)
    }

    fn next_sequence(&self) -> u64 {
        self.size
    }
}
