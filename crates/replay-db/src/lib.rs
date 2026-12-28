//! What a gateway was asked, and what it was told by the world outside: the
//! time, the approver's answers and random numbers. With it, every decision
//! can be made again.
//!
//! A recording is a file with one JSON object per line: a run for every start
//! of the gateway, and a step for every request. [`Recording`] keeps only an
//! index in memory.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// One start of the gateway.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Run {
    /// Sequence number of the first event that can belong to it.
    pub first: u64,
    /// Version of the gateway.
    pub program: String,
    /// Its configuration.
    pub setup: Value,
}

/// One request, with everything needed to handle it again.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// Sequence number of the first event it led to.
    pub first: u64,
    /// The number after its last event. The same as `first` if there is none.
    pub next: u64,
    pub call: Value,
    /// What the world outside answered, in the order it was asked.
    pub answers: Vec<Value>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Line<R, S> {
    Run(R),
    Step(S),
}

/// Appends to a recording. The audit log next to it admits only one writer.
pub struct Recorder {
    file: File,
}

impl Recorder {
    /// Opens or creates a recording that only this user can read.
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut options = OpenOptions::new();
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.create(true).read(true).append(true).open(path)?;
        let complete = complete_length(&mut file)?;
        if complete < file.metadata()?.len() {
            file.set_len(complete)?;
        }
        Ok(Self { file })
    }

    pub fn start(&mut self, run: &Run) -> io::Result<()> {
        self.write(&Line::<_, &Step>::Run(run))
    }

    /// Returns once the step is on disk.
    pub fn add(&mut self, step: &Step) -> io::Result<()> {
        self.write(&Line::<&Run, _>::Step(step))
    }

    fn write(&mut self, line: &impl Serialize) -> io::Result<()> {
        let mut text = serde_json::to_vec(line)?;
        text.push(b'\n');
        self.file.write_all(&text)?;
        self.file.sync_data()
    }
}

/// Bytes up to the last newline. An interrupted write leaves more.
fn complete_length(file: &mut File) -> io::Result<u64> {
    let mut end = file.metadata()?.len();
    let mut block = Vec::new();
    while end > 0 {
        let start = end.saturating_sub(1 << 16);
        file.seek(SeekFrom::Start(start))?;
        block.clear();
        (&*file).take(end - start).read_to_end(&mut block)?;
        if let Some(at) = block.iter().rposition(|b| *b == b'\n') {
            return Ok(start + at as u64 + 1);
        }
        end = start;
    }
    Ok(0)
}

/// Where a step is, without what is in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub first: u64,
    pub next: u64,
    offset: u64,
}

/// A recording to read from, step by step or anywhere.
pub struct Recording {
    file: BufReader<File>,
    runs: Vec<(Run, Vec<Entry>)>,
}

/// A step's numbers. The rest of it is skipped.
#[derive(Deserialize)]
struct Numbers {
    first: u64,
    next: u64,
}

impl Recording {
    /// Reads through the file once. A line that is not finished is left out:
    /// it may just be being written.
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut file = BufReader::new(File::open(path)?);
        let mut runs: Vec<(Run, Vec<Entry>)> = Vec::new();
        let (mut offset, mut line) = (0, String::new());
        for number in 1u64.. {
            line.clear();
            let read = file.read_line(&mut line)?;
            if !line.ends_with('\n') {
                break;
            }
            let bad =
                |why: &str| io::Error::new(ErrorKind::InvalidData, format!("line {number}: {why}"));
            match serde_json::from_str(&line).map_err(|e| bad(&e.to_string()))? {
                Line::Run(run) => runs.push((run, Vec::new())),
                Line::Step(Numbers { first, next }) => {
                    let (run, steps) = runs.last_mut().ok_or_else(|| bad("no run began"))?;
                    let expected = steps.last().map_or(run.first, |step: &Entry| step.next);
                    if first != expected || next < first {
                        return Err(bad("this step does not follow the one before"));
                    }
                    steps.push(Entry { first, next, offset });
                }
            }
            offset += read as u64;
        }
        Ok(Self { file, runs })
    }

    /// Every run with its steps, in order.
    pub fn runs(&self) -> &[(Run, Vec<Entry>)] {
        &self.runs
    }

    pub fn read(&mut self, entry: Entry) -> io::Result<Step> {
        self.file.seek(SeekFrom::Start(entry.offset))?;
        let mut line = String::new();
        self.file.read_line(&mut line)?;
        match serde_json::from_str(&line)? {
            Line::<Run, Step>::Step(step) => Ok(step),
            Line::Run(_) => Err(io::Error::new(ErrorKind::InvalidData, "the recording changed")),
        }
    }

    /// The run and the step that led to an event, as indices into
    /// [`Self::runs`].
    pub fn find(&self, sequence: u64) -> Option<(usize, usize)> {
        let run = self.runs.partition_point(|(run, _)| run.first <= sequence).checked_sub(1)?;
        let (_, steps) = self.runs.get(run)?;
        let step = steps.partition_point(|step| step.next <= sequence);
        steps.get(step).filter(|step| step.first <= sequence).map(|_| (run, step))
    }
}
