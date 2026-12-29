//! Makes appends durable with one sync each.
//!
//! Adding a line to a file and replacing another file changes sizes and
//! directory entries. File systems commit such changes one after the other for
//! the whole disk, so many busy logs wait for each other. The journal has all
//! its blocks from the start and is overwritten in place, which is only a write.
//!
//! What it holds is written to the log, the head and the checkpoints as well,
//! but those reach the disk later. Only after the machine itself went down can
//! they lack something that the journal has.

use crate::seal::SignedSeal;
use crate::store::{options, sync_directory};
use crate::verify::sibling;
use agent_os_contracts::sha256_hex;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub(crate) const SUFFIX: &str = ".journal";
/// Entries start at multiples of this, so writing one never touches another.
const BLOCK: usize = 4096;
/// An entry that is longer makes the file grow.
const SIZE: usize = 256 * BLOCK;

/// One batch of appends. Stored as its hash, a space, itself and a newline.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    /// Tells whether the machine was restarted since.
    pub boot: String,
    /// Where in the log the lines go.
    pub start: u64,
    pub lines: String,
    pub checkpoints: String,
    /// Covers everything up to the end of the lines.
    pub head: String,
}

impl Entry {
    /// The entry that `bytes` start with, and its length. One that was not
    /// written completely does not count.
    fn parse(bytes: &[u8]) -> Option<(Self, usize)> {
        let length = bytes.iter().position(|b| *b == b'\n')?;
        let (hash, entry) = std::str::from_utf8(bytes.get(..length)?).ok()?.split_once(' ')?;
        (sha256_hex(entry) == hash).then_some((serde_json::from_str(entry).ok()?, length + 1))
    }

    /// Everything the journal of `log` has, as one entry.
    fn read_all(log: &Path) -> io::Result<Option<Self>> {
        let bytes = match std::fs::read(sibling(log, SUFFIX)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            read => read?,
        };
        let mut rest = bytes.as_slice();
        let mut all: Option<Self> = None;
        while let Some((entry, length)) = Self::parse(rest) {
            match &mut all {
                None => all = Some(entry),
                Some(all)
                    if all.boot == entry.boot
                        && all.start + all.lines.len() as u64 == entry.start =>
                {
                    all.lines += &entry.lines;
                    all.checkpoints += &entry.checkpoints;
                    all.head = entry.head;
                }
                // Left over from before the journal was last started again.
                Some(_) => break,
            }
            rest = rest.get(length.next_multiple_of(BLOCK)..).unwrap_or_default();
        }
        Ok(all)
    }
}

pub(crate) fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().to_owned()
}

/// The writer's side.
pub(crate) struct Journal {
    pub file: File,
    position: usize,
}

impl Journal {
    /// Starts an empty one. What the last one held must be on disk elsewhere.
    pub fn create(log: &Path) -> io::Result<Self> {
        let path = sibling(log, SUFFIX);
        let mut file = options().write(true).truncate(true).open(&path)?;
        file.write_all(&vec![0; SIZE])?;
        file.sync_all()?;
        sync_directory(&path)?;
        Ok(Self { file, position: 0 })
    }

    /// Returns once the entry is on disk. `settle` has to bring everything
    /// earlier to its place on disk; it is called when the journal is full.
    pub fn add(
        &mut self,
        entry: &Entry,
        settle: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let entry = serde_json::to_string(entry)?;
        let text = format!("{} {entry}\n", sha256_hex(&entry));
        if self.position > 0 && self.position + text.len() > SIZE {
            settle()?;
            self.position = 0;
        }
        let at = SeekFrom::Start(self.position as u64);
        self.file.seek(at)?;
        let written = self.file.write_all(text.as_bytes()).and_then(|()| self.file.sync_data());
        if written.is_err() {
            // Nobody is told that it was kept, so better it is not found either.
            let _ = self.file.seek(at).and_then(|_| self.file.write_all(&[0]));
        }
        self.position += text.len().next_multiple_of(BLOCK);
        written
    }
}

/// The signed head and the events of a log, wherever they are stored.
///
/// To copy a log that is in use, read its checkpoints before this.
pub struct Stored {
    pub head: String,
    log: PathBuf,
    pub(crate) journal: Option<Entry>,
}

impl Stored {
    /// Looks into the journal only if the machine was restarted since it was
    /// written. Without a restart the files have everything, and what is
    /// missing there was removed.
    pub fn open(log: &Path) -> io::Result<Self> {
        Self::find(log, |journal| journal.boot != boot_id())
    }

    /// For the only writer, who puts right whatever happened.
    pub(crate) fn recover(log: &Path) -> io::Result<Self> {
        Self::find(log, |_| true)
    }

    fn find(log: &Path, needed: impl FnOnce(&Entry) -> bool) -> io::Result<Self> {
        let covers = |head: &str| SignedSeal::parse(head).map(|signed| signed.seal.size);
        // Read before the files, which a writer completes before it starts a
        // new journal.
        let journal = Entry::read_all(log)?.filter(needed);
        let head = std::fs::read_to_string(sibling(log, ".head"));
        let known = head.as_deref().ok().and_then(covers);
        let length = std::fs::metadata(log).map_or(0, |file| file.len());
        let journal = journal.filter(|journal| {
            let covered = covers(&journal.head);
            covered.is_some() && covered >= known && journal.start <= length
        });
        let head = journal.as_ref().map_or(head, |journal| Ok(journal.head.clone()))?;
        Ok(Self { head, log: log.to_owned(), journal })
    }

    /// The log from byte `at` on.
    pub fn read_from(&self, at: u64) -> io::Result<impl Read + use<>> {
        let (start, lines) =
            self.journal.as_ref().map_or((u64::MAX, ""), |j| (j.start, j.lines.as_str()));
        let mut file = File::open(&self.log)?;
        file.seek(SeekFrom::Start(at))?;
        let skipped = usize::try_from(at.saturating_sub(start)).unwrap_or(usize::MAX);
        let lines = lines.as_bytes().get(skipped..).unwrap_or_default().to_vec();
        Ok(file.take(start.saturating_sub(at)).chain(Cursor::new(lines)))
    }
}
