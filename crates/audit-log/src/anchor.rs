//! Anchors: parties outside the machine that know which checkpoints there were.
//!
//! Whoever has the log key can sign another history. They cannot take back what
//! an anchor already has.

use crate::seal::{SealKind, SignedSeal, one_spelling};
use crate::verify::{SEAL_VERSION, VerifyError, unreadable};
use agent_os_contracts::ContractVersion;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

/// A party that checkpoints are given to.
pub trait Anchor: Send {
    /// What receipts call it. Has to stay the same for the life of a log.
    fn name(&self) -> &'static str;

    /// Every checkpoint it was given, one per line, if it keeps them. A log
    /// that does not agree with them is not opened.
    fn held(&self) -> io::Result<Option<String>> {
        Ok(None)
    }

    /// Hands over a line of the checkpoints file, without its line break.
    /// Returns once that cannot be undone, with the proof if there is one.
    /// Can be called again with the same checkpoint.
    fn submit(&mut self, checkpoint: &str, now_ms: u64) -> io::Result<Option<String>>;
}

/// A line of `<log>.anchors`: an anchor has this checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub contract_version: ContractVersion,
    pub anchor: String,
    /// How many events the checkpoint covers.
    pub size: u64,
    /// SHA-256 of its line in the checkpoints file.
    pub checkpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
}

/// Reads `<log>.anchors`. A line without its line break was never finished.
pub fn parse_receipts(text: &str) -> Result<Vec<Receipt>, VerifyError> {
    let lines = text.split_inclusive('\n').filter_map(|line| line.strip_suffix('\n'));
    lines
        .enumerate()
        .map(|(at, line)| {
            let malformed = VerifyError::MalformedReceipt(at + 1);
            one_spelling(line).ok_or_else(|| unreadable(line, "/contract_version", malformed))
        })
        .collect()
}

/// A file that somebody else controls and the gateway can only append to. It
/// gets every checkpoint as it is.
pub struct Witness(PathBuf);

impl Witness {
    pub const NAME: &str = "witness";

    /// The file has to exist: one that is gone was taken away.
    pub fn new(path: PathBuf) -> Self {
        Self(path)
    }

    fn named(&self, error: &io::Error) -> io::Error {
        io::Error::new(error.kind(), format!("{}: {error}", self.0.display()))
    }

    fn append(&self, checkpoint: &str) -> io::Result<()> {
        let mut file = OpenOptions::new().read(true).append(true).open(&self.0)?;
        let about = file.metadata()?;
        if !about.is_file() {
            return Err(io::Error::other("the witness is not a file"));
        }
        let line = format!("{checkpoint}\n");
        let mut end = Vec::new();
        file.seek(SeekFrom::Start(about.len().saturating_sub(line.len() as u64 + 1)))?;
        file.read_to_end(&mut end)?;
        let before = end.strip_suffix(line.as_bytes());
        // It may have arrived before a crash.
        if !before.is_some_and(|before| before.is_empty() || before == b"\n") {
            let is_whole = end.last().is_none_or(|byte| *byte == b'\n');
            let text = if is_whole { line } else { format!("\n{line}") };
            file.write_all(text.as_bytes())?;
        }
        file.sync_all()
    }
}

impl Anchor for Witness {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn held(&self) -> io::Result<Option<String>> {
        std::fs::read_to_string(&self.0).map(Some).map_err(|e| self.named(&e))
    }

    fn submit(&mut self, checkpoint: &str, _now_ms: u64) -> io::Result<Option<String>> {
        self.append(checkpoint).map(|()| None).map_err(|e| self.named(&e))
    }
}

/// The checkpoints that an anchor holds.
///
/// Nothing can be removed from a witness, so what an interrupted write left
/// stays there. The same checkpoint follows it, because it had no receipt yet.
pub(crate) fn parse_held(text: &str, key: &VerifyingKey) -> Result<Vec<SignedSeal>, VerifyError> {
    let bad = || VerifyError::BadSeal("a checkpoint of the witness");
    let mut seals = Vec::new();
    let mut unfinished: Vec<&str> = Vec::new();
    for line in text.split_inclusive('\n').filter_map(|line| line.strip_suffix('\n')) {
        match SignedSeal::parse(line) {
            None => match unreadable(line, SEAL_VERSION, bad()) {
                error @ VerifyError::Version(_) => return Err(error),
                _ => unfinished.push(line),
            },
            Some(seal) => {
                let is_ours = seal.open(SealKind::Checkpoint, key).is_some();
                if !is_ours || !unfinished.drain(..).all(|part| line.starts_with(part)) {
                    return Err(bad());
                }
                seals.push(seal);
            }
        }
    }
    Ok(seals)
}
