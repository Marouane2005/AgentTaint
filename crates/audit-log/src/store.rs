use crate::merkle::Merkle;
use crate::seal::{Seal, SealKind, SignedSeal};
use crate::verify::{Record, VerifyError, event_hash, scan, sibling};
use agent_os_contracts::{
    AuditError, AuditEvent, AuditSink, ContractVersion, EventKind, GENESIS_HASH, canonical_json,
    sha256_hex,
};
use ed25519_dalek::SigningKey;
use fs4::fs_std::FileExt;
use serde_json::{Value, json, value::RawValue};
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
            file: file.try_clone()?,
        };
        let fresh = file.metadata()?.len() == 0
            && !sibling(path, ".head").exists()
            && !sibling(path, ".checkpoints").exists();
        if fresh {
            log.write_head(now_ms)?;
            return Ok(log);
        }
        drop_unfinished_line(&sibling(path, ".checkpoints"))?;
        let scan = scan(path, &log.key.verifying_key(), &[], visit)?;
        log.size = scan.head.size;
        log.head_hash = scan.head.head_hash;
        log.merkle = scan.merkle;
        if scan.tail_bytes > 0 {
            let mut tail = Vec::new();
            file.seek(SeekFrom::Start(scan.sealed_bytes))?;
            file.read_to_end(&mut tail)?;
            let kept = sibling(path, &format!(".discarded-{}-{now_ms}", log.size));
            let mut side = options().write(true).create_new(true).open(&kept)?;
            side.write_all(&tail)?;
            side.sync_all()?;
            file.set_len(scan.sealed_bytes)?;
            file.sync_all()?;
            let payload = json!({ "bytes": tail.len(), "sha256": sha256_hex(&tail) });
            log.append("", EventKind::LogRecovered, &payload, None, now_ms)?;
        }
        Ok(log)
    }

    /// Signs a checkpoint over the current log, stores it and returns it so
    /// that a copy can be kept outside this machine.
    pub fn checkpoint(&mut self, now_ms: u64) -> Result<SignedSeal, AuditError> {
        self.guarded(|log| {
            let seal = log.seal(SealKind::Checkpoint, now_ms)?;
            let path = sibling(&log.path, ".checkpoints");
            let mut file = options().append(true).open(&path)?;
            file.write_all(format!("{}\n", serde_json::to_string(&seal)?).as_bytes())?;
            file.sync_data()?;
            sync_directory(&path)?;
            Ok(seal)
        })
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
        let event = self.guarded(|log| {
            let payload = RawValue::from_string(canonical_json(payload))?;
            let event = AuditEvent {
                contract_version: ContractVersion::CURRENT,
                sequence: log.size,
                session_id: session_id.to_owned(),
                kind,
                payload_hash: sha256_hex(payload.get()),
                previous_hash: log.head_hash.clone(),
                timestamp_ms,
                decision_id: decision_id.map(str::to_owned),
            };
            let record = Record { event, payload };
            log.file.write_all(format!("{}\n", serde_json::to_string(&record)?).as_bytes())?;
            log.file.sync_data()?;
            log.head_hash = event_hash(&record.event)?;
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
