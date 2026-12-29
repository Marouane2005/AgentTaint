use crate::anchor::{Anchor, Receipt, parse_held};
use crate::journal::{self, Entry, Journal, Stored, boot_id};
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
use std::mem::take;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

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

/// Gives the checkpoints of a log to its anchors.
struct Anchoring {
    links: Vec<Link>,
    /// Where the log is.
    path: PathBuf,
    /// The last checkpoint. It is on disk.
    last: Option<SignedSeal>,
    /// When an anchor failed last, and how.
    refused: Option<(u64, String)>,
    /// A receipt was perhaps written in part.
    failed: bool,
}

/// The single writer of a log.
///
/// Threads can share it: `&AuditLog` is an [`AuditSink`] too. What they append
/// while the disk is busy is then written together, with one sync. With anchors
/// they take turns instead, because nothing may follow a checkpoint before it is
/// anchored.
pub struct AuditLog {
    key: SigningKey,
    checkpoint_every: u64,
    /// Taken before `disk`, and held for a whole append.
    anchoring: Option<Mutex<Anchoring>>,
    state: Mutex<State>,
    /// Taken before `state`, and held for as long as a batch is written.
    disk: Mutex<Disk>,
}

/// The log as it will be once everything queued is written.
#[derive(Default)]
struct State {
    size: u64,
    head_hash: String,
    merkle: Merkle,
    timestamp_ms: u64,
    /// Waits to be written.
    lines: String,
    checkpoints: String,
    /// How many requests were queued so far, and how many of them are done.
    queued: u64,
    stored: u64,
    /// A write failed part-way, so what is on disk is unknown until the log is
    /// opened again.
    failed: bool,
}

struct Disk {
    path: PathBuf,
    log: File,
    checkpoints: Option<File>,
    /// The current head, unless it is certain to be on disk.
    head: Option<File>,
    journal: Journal,
    boot: String,
    /// Length of the log.
    bytes: u64,
    /// How many events are there when the log is opened again.
    kept: u64,
    is_anchored: bool,
}

pub(crate) fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

pub(crate) fn sync_directory(path: &Path) -> io::Result<()> {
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

/// Replaces the head atomically, so that readers never see half of one. Only if
/// it is `durable` does that hold after a power failure too.
fn replace_head(log: &Path, head: &str, durable: bool) -> io::Result<File> {
    let path = sibling(log, ".head");
    let temporary = sibling(log, ".head.tmp");
    let mut file = options().write(true).truncate(true).open(&temporary)?;
    file.write_all(head.as_bytes())?;
    if durable {
        file.sync_data()?;
    }
    std::fs::rename(&temporary, &path)?;
    if durable {
        sync_directory(&path)?;
    }
    Ok(file)
}

fn add_checkpoints(log: &Path, lines: &str) -> io::Result<File> {
    let mut file = options().append(true).open(sibling(log, ".checkpoints"))?;
    file.write_all(lines.as_bytes())?;
    Ok(file)
}

/// Brings what only the journal has to its place on disk.
fn restore(log: &Path, journal: &Entry, lines: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).open(log)?;
    file.seek(SeekFrom::Start(journal.start))?;
    file.write_all(lines)?;
    file.sync_all()?;
    let stored = match std::fs::read_to_string(sibling(log, ".checkpoints")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        read => read?,
    };
    let missing: String =
        journal.checkpoints.split_inclusive('\n').filter(|line| !stored.contains(line)).collect();
    if !journal.checkpoints.is_empty() {
        add_checkpoints(log, &missing)?.sync_all()?;
    }
    replace_head(log, &journal.head, true).map(drop)
}

impl Disk {
    /// Returns once the lines and the head that covers them are on disk.
    fn write(&mut self, entry: &Entry, size: u64) -> io::Result<()> {
        let Self { path, log, checkpoints, head, .. } = self;
        self.journal.add(entry, || settle(path, log, checkpoints, head))?;
        self.kept = size;
        // In the reverse of the order they are read.
        self.log.write_all(entry.lines.as_bytes())?;
        self.bytes += entry.lines.len() as u64;
        self.head = Some(replace_head(&self.path, &entry.head, false)?);
        if !entry.checkpoints.is_empty() {
            // Kept open, because only this file is told if writing it fails later.
            match &mut self.checkpoints {
                Some(file) => file.write_all(entry.checkpoints.as_bytes())?,
                None => self.checkpoints = Some(add_checkpoints(&self.path, &entry.checkpoints)?),
            }
            if self.is_anchored {
                // Nobody else gets a checkpoint that only the journal has for sure.
                settle(&self.path, &self.log, &self.checkpoints, &mut self.head)?;
            }
        }
        Ok(())
    }
}

/// Makes sure that the journal is not needed any more.
fn settle(
    path: &Path,
    log: &File,
    checkpoints: &Option<File>,
    head: &mut Option<File>,
) -> io::Result<()> {
    let Some(newest) = head else { return Ok(()) };
    log.sync_data()?;
    newest.sync_data()?;
    if let Some(file) = checkpoints {
        file.sync_data()?;
    }
    sync_directory(path)?;
    *head = None;
    Ok(())
}

fn lock<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, AuditError> {
    mutex.lock().map_err(|_| stopped())
}

fn stopped() -> AuditError {
    AuditError("an earlier write failed; reopen the log".into())
}

impl Anchoring {
    /// Gives the last checkpoint to every anchor that does not have it.
    fn deliver(&mut self, now_ms: u64) -> Result<(), AuditError> {
        if self.failed {
            return Err(stopped());
        }
        let Some(last) = &self.last else { return Ok(()) };
        for Link { anchor, is_waiting } in self.links.iter_mut().filter(|link| link.is_waiting) {
            if let Some((at, why)) = &self.refused {
                if now_ms.abs_diff(*at) < RETRY_MS {
                    return Err(AuditError(why.clone()));
                }
            }
            let name = anchor.name();
            let failed = |e: io::Error| AuditError(format!("no anchor in {name:?}: {e}"));
            let line = serde_json::to_string(last).map_err(|e| failed(e.into()))?;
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
            append_line(&sibling(&self.path, ".anchors"), &receipt).map_err(|e| {
                self.failed = true;
                AuditError(e.to_string())
            })?;
            self.refused = None;
            *is_waiting = false;
        }
        Ok(())
    }

    /// Hands over a checkpoint that was just stored.
    fn add(&mut self, checkpoint: SignedSeal, now_ms: u64) -> Result<(), AuditError> {
        self.last = Some(checkpoint);
        self.links.iter_mut().for_each(|link| link.is_waiting = true);
        self.deliver(now_ms)
    }
}

impl AuditLog {
    /// Opens or creates a log, verifies all of it and passes every record to
    /// `visit`. A checkpoint is written every `checkpoint_every` events.
    ///
    /// What the journal of an interrupted writer has is put in place first.
    /// Bytes after the signed head belong to an append that never completed,
    /// so nothing was released on their strength. They are moved to a side
    /// file and the recovery itself is recorded. So is anything that is not
    /// what the journal says.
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
        let public = key.verifying_key();
        let mut held = Vec::new();
        for anchor in &anchors {
            if let Some(text) = anchor.held()? {
                held.push((anchor.name(), parse_held(&text, &public)?));
            }
        }
        let all_held: Vec<_> = held.iter().flat_map(|(_, seals)| seals).cloned().collect();
        let is_anchored = !anchors.is_empty();
        let links = anchors.into_iter().map(|anchor| Link { anchor, is_waiting: false });
        let mut anchoring = Anchoring {
            links: links.collect(),
            path: path.to_owned(),
            last: None,
            refused: None,
            failed: false,
        };
        let mut state = State { head_hash: GENESIS_HASH.to_owned(), ..State::default() };
        let mut bytes = 0;
        let mut tail = Vec::new();
        if is_fresh(path) {
            if let Some(sealed) = all_held.iter().map(|seal| seal.seal.size).max() {
                return Err(VerifyError::Truncated { sealed, found: 0 }.into());
            }
            state.timestamp_ms = now_ms;
            let (_, head) = state.seal(SealKind::Head, &key).map_err(io::Error::from)?;
            replace_head(path, &head, true)?;
        } else {
            drop_unfinished_line(&sibling(path, ".checkpoints"))?;
            drop_unfinished_line(&sibling(path, ".anchors"))?;
            let all = Position::default();
            let scan = scan(path, Stored::recover, &public, &all_held, all, visit)?;
            let receipts = read_receipts(path, &scan.checkpoints)?;
            for (name, held) in &held {
                check_witness(name, held, &scan.checkpoints, &receipts)?;
            }
            anchoring.last = scan.checkpoints.last().cloned();
            // An older checkpoint is covered by the next one.
            if let Some(last) = anchoring.last.as_ref().filter(|s| s.seal.size == scan.head.size) {
                for link in &mut anchoring.links {
                    let name = link.anchor.name();
                    link.is_waiting = !receipts.iter().any(|(r, s)| r.anchor == name && s == last);
                }
            }
            // Before anything is moved: the recovery below has to be recorded.
            anchoring.deliver(now_ms)?;
            state.size = scan.head.size;
            state.head_hash = scan.head.head_hash;
            state.merkle = scan.position.merkle;
            bytes = scan.position.bytes;
            let start = scan.journal.as_ref().map_or(bytes, |j| j.start.min(bytes));
            let lines = scan.journal.as_ref().and_then(|j| {
                j.lines.as_bytes().get(..usize::try_from(bytes.checked_sub(j.start)?).ok()?)
            });
            let lines = lines.unwrap_or_default();
            file.seek(SeekFrom::Start(start))?;
            file.read_to_end(&mut tail)?;
            if let Some(rest) = tail.strip_prefix(lines) {
                tail = rest.to_vec();
            } else if lines.starts_with(&tail) {
                tail.clear();
            }
            if !tail.is_empty() {
                let kept = sibling(path, &format!(".discarded-{}-{now_ms}", state.size));
                let mut side = options().write(true).create_new(true).open(&kept)?;
                side.write_all(&tail)?;
                side.sync_all()?;
                sync_directory(&kept)?;
            }
            if let Some(journal) = &scan.journal {
                restore(path, journal, lines)?;
            }
            if !tail.is_empty() {
                file.set_len(bytes)?;
                file.sync_all()?;
            }
        }
        let disk = Disk {
            path: path.to_owned(),
            log: file,
            checkpoints: None,
            head: None,
            journal: Journal::create(path)?,
            boot: boot_id(),
            bytes,
            kept: state.size,
            is_anchored,
        };
        let mut log = Self {
            key,
            checkpoint_every: checkpoint_every.max(1),
            anchoring: is_anchored.then(|| Mutex::new(anchoring)),
            state: Mutex::new(state),
            disk: Mutex::new(disk),
        };
        if !tail.is_empty() {
            let payload = json!({ "bytes": tail.len(), "sha256": sha256_hex(&tail) });
            log.append("", EventKind::LogRecovered, &payload, None, now_ms)?;
        }
        if let Some(anchoring) = &log.anchoring {
            let covered = lock(anchoring)?.last.as_ref().map_or(0, |last| last.seal.size);
            if covered < log.next_sequence() {
                log.checkpoint(now_ms)?;
            }
        }
        Ok(log)
    }

    /// Waits for the turn to add something, which comes once every anchor has
    /// the last checkpoint. Without anchors nobody has to wait.
    fn turn(&self, now_ms: u64) -> Result<Option<MutexGuard<'_, Anchoring>>, AuditError> {
        let Some(anchoring) = &self.anchoring else { return Ok(None) };
        let mut anchoring = lock(anchoring)?;
        anchoring.deliver(now_ms)?;
        Ok(Some(anchoring))
    }

    /// Signs a checkpoint over the current log, stores and anchors it, and
    /// returns it so that a copy can be kept outside this machine.
    pub fn checkpoint(&self, now_ms: u64) -> Result<SignedSeal, AuditError> {
        let turn = self.turn(now_ms)?;
        let (seal, ticket) = self.queue(|state| {
            state.timestamp_ms = now_ms;
            let (seal, line) = state.seal(SealKind::Checkpoint, &self.key)?;
            state.checkpoints += &format!("{line}\n");
            Ok(seal)
        })?;
        self.store(ticket)?;
        if let Some(mut anchoring) = turn {
            anchoring.add(seal.clone(), now_ms)?;
        }
        Ok(seal)
    }

    /// Adds something to the next batch. The ticket is for [`Self::store`].
    fn queue<T>(
        &self,
        add: impl FnOnce(&mut State) -> serde_json::Result<T>,
    ) -> Result<(T, u64), AuditError> {
        let mut state = lock(&self.state)?;
        if state.failed {
            return Err(stopped());
        }
        let added = add(&mut state).map_err(|e| {
            state.failed = true;
            AuditError(e.to_string())
        })?;
        state.queued += 1;
        Ok((added, state.queued))
    }

    /// Returns once what the ticket stands for is on disk. The first to get the
    /// disk writes for everybody who queued until then.
    fn store(&self, ticket: u64) -> Result<(), AuditError> {
        let mut disk = lock(&self.disk)?;
        let mut state = lock(&self.state)?;
        if state.stored >= ticket {
            return Ok(());
        }
        if state.failed {
            return Err(stopped());
        }
        let sealed = state.seal(SealKind::Head, &self.key);
        let (size, queued) = (state.size, state.queued);
        let (lines, checkpoints) = (take(&mut state.lines), take(&mut state.checkpoints));
        drop(state);

        let written = sealed.map_err(io::Error::from).and_then(|(_, head)| {
            let (boot, start) = (disk.boot.clone(), disk.bytes);
            disk.write(&Entry { boot, start, lines, checkpoints, head }, size)
        });
        let mut state = lock(&self.state)?;
        match written {
            Ok(()) => state.stored = queued,
            Err(_) => {
                state.failed = true;
                state.size = disk.kept;
            }
        }
        written.map_err(|e| AuditError(e.to_string()))
    }
}

impl State {
    /// Signs what is there now. Returns it as stored too.
    fn seal(&self, kind: SealKind, key: &SigningKey) -> serde_json::Result<(SignedSeal, String)> {
        let seal = Seal {
            contract_version: ContractVersion::CURRENT,
            kind,
            size: self.size,
            head_hash: self.head_hash.clone(),
            merkle_root: self.merkle.root(),
            timestamp_ms: self.timestamp_ms,
        };
        let seal = SignedSeal::sign(seal, key)?;
        let text = serde_json::to_string(&seal)?;
        Ok((seal, text))
    }
}

impl Drop for AuditLog {
    fn drop(&mut self) {
        let (Ok(state), Ok(disk)) = (self.state.get_mut(), self.disk.get_mut()) else { return };
        let Disk { path, log, checkpoints, head, .. } = disk;
        // Otherwise the next one to open the log needs the journal.
        if !state.failed && settle(path, log, checkpoints, head).is_ok() {
            let _ = std::fs::remove_file(sibling(path, journal::SUFFIX));
        }
    }
}

impl AuditSink for &AuditLog {
    fn append(
        &mut self,
        session_id: &str,
        kind: EventKind,
        payload: &Value,
        decision_id: Option<&str>,
        timestamp_ms: u64,
    ) -> Result<AuditEvent, AuditError> {
        let turn = self.turn(timestamp_ms)?;
        let ((event, checkpoint), ticket) = self.queue(|state| {
            let (size, previous) = (state.size, &state.head_hash);
            let record = Record::following(
                size,
                previous,
                session_id,
                kind,
                payload,
                decision_id,
                timestamp_ms,
            )?;
            state.lines += &format!("{}\n", serde_json::to_string(&record)?);
            state.head_hash = record.hash()?;
            state.merkle.push(state.head_hash.as_bytes());
            state.size += 1;
            state.timestamp_ms = timestamp_ms;
            let mut checkpoint = None;
            if state.size % self.checkpoint_every == 0 {
                let (seal, line) = state.seal(SealKind::Checkpoint, &self.key)?;
                state.checkpoints += &format!("{line}\n");
                checkpoint = Some(seal);
            }
            Ok((record.event, checkpoint))
        })?;
        self.store(ticket)?;
        if let (Some(mut anchoring), Some(checkpoint)) = (turn, checkpoint) {
            anchoring.add(checkpoint, timestamp_ms)?;
        }
        Ok(event)
    }

    fn next_sequence(&self) -> u64 {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).size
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
        (&*self).append(session_id, kind, payload, decision_id, timestamp_ms)
    }

    fn next_sequence(&self) -> u64 {
        (&self).next_sequence()
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{Outside, verify_anchored, verify_log};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tempfile::TempDir;

    fn open(path: &Path) -> AuditLog {
        AuditLog::open(path, SigningKey::from_bytes(&[1; 32]), 4, 0, |_| {}).unwrap()
    }

    fn append(mut log: &AuditLog, n: u64) -> Result<AuditEvent, AuditError> {
        log.append("s", EventKind::Decision, &json!(n), None, n)
    }

    fn events(path: &Path) -> u64 {
        let key = SigningKey::from_bytes(&[1; 32]).verifying_key();
        verify_log(path, &key, &[]).unwrap().events
    }

    /// Keeps the disk busy until ten threads wait for it.
    fn append_together(log: &AuditLog) -> Vec<Result<AuditEvent, AuditError>> {
        let returned = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let disk = log.disk.lock().unwrap();
            let queued = log.state.lock().unwrap().queued;
            let returned = &returned;
            let one = |n| {
                scope.spawn(move || {
                    let result = append(log, n);
                    returned.store(true, Ordering::SeqCst);
                    result
                })
            };
            let threads: Vec<_> = (0..10).map(one).collect();
            while log.state.lock().unwrap().queued < queued + 10 {
                std::thread::yield_now();
            }
            assert!(!returned.load(Ordering::SeqCst), "an append did not wait for the disk");
            drop(disk);
            threads.into_iter().map(|thread| thread.join().unwrap()).collect()
        })
    }

    #[test]
    fn what_waits_for_the_disk_is_written_with_one_sync() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("log");
        let log = open(&path);
        assert!(append_together(&log).iter().all(Result::is_ok));
        let journal = std::fs::read(sibling(&path, journal::SUFFIX)).unwrap();
        let entries = journal.chunks(4096).filter(|block| block.contains(&b'\n')).count();
        assert_eq!((entries, events(&path)), (1, 10));
        drop(log);
        assert_eq!(events(&path), 10);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn invariant_06_a_failed_sync_fails_everybody_who_waited_for_it() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("log");
        let log = open(&path);
        append(&log, 0).unwrap();
        // Takes every write, and cannot be synced.
        log.disk.lock().unwrap().journal.file = File::create("/dev/null").unwrap();
        assert!(append_together(&log).iter().all(Result::is_err));
        assert_eq!(log.next_sequence(), 1);
        for result in [append(&log, 1).map(drop), log.checkpoint(0).map(drop)] {
            assert!(result.unwrap_err().to_string().contains("reopen"));
        }
        assert_eq!(events(&path), 1);
        drop(log);
        let log = open(&path);
        append(&log, 1).unwrap();
        assert_eq!(events(&path), 2);
    }

    #[test]
    fn an_event_that_only_reached_the_journal_is_there_after_reopening() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("log");
        let log = open(&path);
        append(&log, 0).unwrap();
        // Cannot be written to.
        log.disk.lock().unwrap().log = File::open(dir.path().join("log.head")).unwrap();
        assert!(append(&log, 1).is_err());
        assert_eq!((log.next_sequence(), events(&path)), (2, 1));
        assert!(append(&log, 2).is_err());
        drop(log);
        assert_eq!(open(&path).next_sequence(), 2);
        assert_eq!(events(&path), 2);
    }

    /// Takes a checkpoint only if the log ends with it, here on disk too.
    struct Strict {
        log: PathBuf,
        taken: Arc<Mutex<String>>,
        is_down: bool,
    }

    impl Anchor for Strict {
        fn name(&self) -> &'static str {
            "witness"
        }

        fn submit(&mut self, checkpoint: &str, _now_ms: u64) -> io::Result<Option<String>> {
            if self.is_down {
                return Err(io::Error::other("not reachable"));
            }
            let size = SignedSeal::parse(checkpoint).unwrap().seal.size;
            let log = std::fs::read_to_string(&self.log)?;
            assert_eq!(log.lines().count() as u64, size, "the log went on without the anchor");
            *self.taken.lock().unwrap() += &format!("{checkpoint}\n");
            Ok(None)
        }
    }

    fn open_strict(
        path: &Path,
        is_down: bool,
    ) -> (Result<AuditLog, OpenError>, Arc<Mutex<String>>) {
        let taken = Arc::<Mutex<String>>::default();
        let strict = Strict { log: path.to_owned(), taken: Arc::clone(&taken), is_down };
        let key = SigningKey::from_bytes(&[1; 32]);
        (AuditLog::open_anchored(path, key, 4, 0, vec![Box::new(strict)], |_| {}), taken)
    }

    fn anchored(path: &Path, taken: &Mutex<String>) -> (usize, u64) {
        let witness = Some(taken.lock().unwrap().clone());
        let outside = Outside { witness, authority: None, max_delay_ms: 0 };
        let key = SigningKey::from_bytes(&[1; 32]).verifying_key();
        let report = verify_anchored(path, &key, &[], &outside).unwrap();
        (report.anchors[0].checkpoints, report.anchors[0].events)
    }

    #[test]
    fn invariant_02_threads_do_not_get_ahead_of_the_anchors() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("log");
        let (log, taken) = open_strict(&path, false);
        let log = log.unwrap();
        std::thread::scope(|scope| {
            for n in 0..10 {
                let log = &log;
                scope.spawn(move || (0..4).for_each(|_| drop(append(log, n).unwrap())));
            }
        });
        // What an anchor has does not depend on the journal.
        assert!(log.disk.lock().unwrap().head.is_none());
        assert_eq!(anchored(&path, &taken), (10, 40));
    }

    #[test]
    fn a_checkpoint_that_only_reached_the_journal_is_anchored_after_reopening() {
        let dir = TempDir::new().unwrap();
        let (path, after) = (dir.path().join("log"), dir.path().join("after"));
        let (log, _) = open_strict(&path, true);
        let log = log.unwrap();
        (0..3).for_each(|n| drop(append(&log, n).unwrap()));
        assert!(append(&log, 3).unwrap_err().to_string().contains("not reachable"));
        // As a power failure leaves it: the checkpoint never got to its file.
        for suffix in ["", ".head", journal::SUFFIX] {
            std::fs::copy(sibling(&path, suffix), sibling(&after, suffix)).unwrap();
        }
        assert!(matches!(open_strict(&after, true).0, Err(OpenError::Append(_))));
        let (log, taken) = open_strict(&after, false);
        append(&log.unwrap(), 4).unwrap();
        assert_eq!(anchored(&after, &taken), (1, 4));
        assert_eq!(
            std::fs::read_to_string(sibling(&after, ".checkpoints")).unwrap(),
            *taken.lock().unwrap()
        );
    }
}
