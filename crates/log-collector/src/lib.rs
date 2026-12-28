//! Verified copies of logs that other machines write.
//!
//! A copy only ever grows. The bytes it has are never replaced by what the
//! other side sends; new ones are added after the signed head has been checked
//! against old and new together. So a log that was cut, rolled back or
//! rewritten over there is noticed here, even by somebody who has its key.
//!
//! How the bytes travel is up to a command, usually `ssh`.
#![cfg(unix)]

use agent_os_audit_log::{LogReader, VerifyError, VerifyingKey};
use agent_os_contracts::{CollectionAlarm, CollectionStatus, ContractVersion};
use fs4::fs_std::FileExt;
use serde::{Deserialize, Serialize};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const LOG: &str = "audit.log";
const HEAD: &str = "audit.log.head";
const CHECKPOINTS: &str = "audit.log.checkpoints";
/// The seals of a log with a million events take less.
const MAX_SEALS: u64 = 64 << 20;
/// Per transfer, so that a broken sender cannot fill the disk.
/// shortcut: a log that grew by more never catches up, send it in parts then.
const MAX_BYTES: u64 = 8 << 30;

#[derive(Debug, thiserror::Error)]
pub enum CollectError {
    /// The log is not the one that was collected before, or not intact.
    #[error("the log does not continue the copy: {0}")]
    Tampered(VerifyError),
    #[error("the log cannot be fetched: {0}")]
    Unreachable(String),
    #[error("the copy cannot be stored: {0}")]
    Store(#[from] io::Error),
    #[error("the copy itself does not verify: {0}")]
    Damaged(VerifyError),
}

/// What comes before the bytes of the log.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Seals {
    head: String,
    checkpoints: String,
}

fn sibling(log: &Path, suffix: &str) -> PathBuf {
    let mut name = log.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// The sending side: reads from `input` how many bytes the copy has, and
/// writes the seals and the rest of the log. It can be the forced command of an
/// SSH key, which then gives access to nothing but this log.
pub fn send(log: &Path, input: impl BufRead, mut output: impl Write) -> io::Result<()> {
    let mut line = String::new();
    input.take(32).read_line(&mut line)?;
    let held: u64 = line.trim().parse().map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
    // Read in the reverse of the order they are written, so that a log in use
    // never looks shorter than its seals.
    let checkpoints = match std::fs::read_to_string(sibling(log, ".checkpoints")) {
        Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
        read => read?,
    };
    let head = std::fs::read_to_string(sibling(log, ".head"))?;
    writeln!(output, "{}", serde_json::to_string(&Seals { head, checkpoints })?)?;
    let mut file = File::open(log)?;
    file.seek(SeekFrom::Start(held))?;
    io::copy(&mut file, &mut output)?;
    output.flush()
}

/// The copy of one log, in a folder of its own.
pub struct Copy {
    folder: PathBuf,
    /// Has another name of the copied log, next to seals that were not checked
    /// yet.
    incoming: PathBuf,
    reader: LogReader,
    log: File,
}

/// What a transfer brought.
#[derive(Debug, PartialEq, Eq)]
pub struct Received {
    pub events: u64,
    pub new: u64,
}

fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.mode(0o600);
    options
}

fn write(path: &Path, text: &str) -> io::Result<()> {
    let mut file = options().write(true).create(true).truncate(true).open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_data()
}

impl Copy {
    /// Opens or creates the copy in `folder` of a log signed with `key`.
    pub fn open(folder: &Path, key: VerifyingKey) -> Result<Self, CollectError> {
        let incoming = folder.join("incoming");
        DirBuilder::new().recursive(true).mode(0o700).create(&incoming)?;
        let log = options().read(true).append(true).create(true).open(folder.join(LOG))?;
        if !FileExt::try_lock_exclusive(&log)? {
            let why = "another collector uses it";
            return Err(io::Error::new(ErrorKind::WouldBlock, why).into());
        }
        let linked = incoming.join(LOG);
        match std::fs::remove_file(&linked) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
            _ => std::fs::hard_link(folder.join(LOG), &linked)?,
        }
        let mut copy =
            Self { folder: folder.to_owned(), incoming, reader: LogReader::new(&linked, key), log };
        if folder.join(HEAD).exists() {
            for name in [HEAD, CHECKPOINTS] {
                match std::fs::read_to_string(folder.join(name)) {
                    Ok(text) => write(&copy.incoming.join(name), &text)?,
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
            copy.reader.read_new(|_| {}).map_err(CollectError::Damaged)?;
        } else if copy.log.metadata()?.len() > 0 && folder.join(CHECKPOINTS).exists() {
            // Without its head, nothing says how much was there.
            return Err(CollectError::Damaged(VerifyError::MissingHead));
        }
        // What an interrupted transfer left behind was never checked.
        copy.log.set_len(copy.reader.sealed_bytes())?;
        Ok(copy)
    }

    /// How many bytes the sender can leave out.
    pub fn held(&self) -> u64 {
        self.reader.sealed_bytes()
    }

    /// Adds what [`send`] wrote. After an error the copy is as it was.
    pub fn receive(&mut self, input: impl Read) -> Result<Received, CollectError> {
        let received = self.take(input);
        if received.is_err() {
            // Up to the head that is in place, which may be the new one.
            self.log.set_len(self.held())?;
        }
        received
    }

    fn take(&mut self, input: impl Read) -> Result<Received, CollectError> {
        let broken = |e: io::Error| CollectError::Unreachable(e.to_string());
        let mut input = BufReader::new(input);
        let mut line = String::new();
        input.by_ref().take(MAX_SEALS).read_line(&mut line).map_err(broken)?;
        let seals: Seals =
            serde_json::from_str(&line).map_err(|e| CollectError::Unreachable(e.to_string()))?;
        write(&self.incoming.join(CHECKPOINTS), &seals.checkpoints)?;
        write(&self.incoming.join(HEAD), &seals.head)?;
        io::copy(&mut input.take(MAX_BYTES), &mut self.log)?;
        self.log.sync_data()?;

        let mut reader = self.reader.clone();
        let mut new = 0;
        let report = reader.read_new(|_| new += 1).map_err(CollectError::Tampered)?;
        // An append may have been under way over there.
        self.log.set_len(reader.sealed_bytes())?;
        self.log.sync_data()?;
        // In this order a failure in between leaves a log that verifies.
        std::fs::rename(self.incoming.join(HEAD), self.folder.join(HEAD))?;
        self.reader = reader;
        std::fs::rename(self.incoming.join(CHECKPOINTS), self.folder.join(CHECKPOINTS))?;
        File::open(&self.folder)?.sync_all()?;
        Ok(Received { events: report.events, new })
    }

    /// Stores next to the copy how a transfer at `now_ms` ended, for whoever
    /// reads the copy. The first alarm stays until somebody removes the file.
    pub fn note(
        &self,
        result: &Result<Received, CollectError>,
        now_ms: u64,
    ) -> Result<(), CollectError> {
        let path = self.folder.join(CollectionStatus::FILE);
        let alarm = |error: String| CollectionAlarm { at_ms: now_ms, error };
        let (contact, earlier) = match std::fs::read_to_string(&path) {
            Ok(text) => match serde_json::from_str::<CollectionStatus>(&text) {
                Ok(status) => (status.contact_at_ms, status.alarm),
                // It may have held an alarm.
                Err(e) => (None, Some(alarm(format!("the earlier status is not readable: {e}")))),
            },
            Err(e) if e.kind() == ErrorKind::NotFound => (None, None),
            Err(e) => return Err(e.into()),
        };
        let new = match result {
            Err(error @ (CollectError::Tampered(_) | CollectError::Damaged(_))) => {
                Some(alarm(error.to_string()))
            }
            _ => None,
        };
        let status = CollectionStatus {
            contract_version: ContractVersion::CURRENT,
            tried_at_ms: now_ms,
            contact_at_ms: if result.is_ok() { Some(now_ms) } else { contact },
            error: result.as_ref().err().map(ToString::to_string),
            alarm: earlier.or(new),
        };
        let temporary = self.incoming.join(CollectionStatus::FILE);
        write(&temporary, &serde_json::to_string(&status).map_err(io::Error::from)?)?;
        Ok(std::fs::rename(&temporary, &path)?)
    }

    /// Runs `command`, which has to end up in [`send`], and adds what it writes.
    pub fn fetch(&mut self, command: &[String]) -> Result<Received, CollectError> {
        let unreachable = |e: io::Error| CollectError::Unreachable(e.to_string());
        let (program, arguments) = command
            .split_first()
            .ok_or_else(|| CollectError::Unreachable("there is no command".to_owned()))?;
        let mut child = Command::new(program)
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(unreachable)?;
        // A command that ended already is told apart by its exit code.
        let asked = child.stdin.take().map(|mut input| writeln!(input, "{}", self.held()));
        let received = match child.stdout.take() {
            Some(output) => self.receive(output),
            None => Err(CollectError::Unreachable("the command has no output".to_owned())),
        };
        let status = child.wait().map_err(unreachable)?;
        // A transfer that broke off looks like a log that was cut.
        if !status.success() || asked.is_none_or(|sent| sent.is_err()) {
            if let Err(CollectError::Tampered(_) | CollectError::Unreachable(_)) = received {
                return Err(CollectError::Unreachable(format!("the command ended with {status}")));
            }
        }
        received
    }
}
