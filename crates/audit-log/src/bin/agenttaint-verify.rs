//! Offline audit log verifier. Needs only the log files and the public key.

use agent_os_audit_log::{
    Authority, Outside, SignedSeal, Timestamps, Witness, read_verifying_key, verify_anchored,
};
use clap::Parser;
use std::path::{Path, PathBuf};
use std::{error::Error, process::ExitCode};

/// Checks an AgentTaint audit log for modified, deleted, reordered, inserted
/// or cut-off events. Exits with 0 if it is intact, 1 if not, 2 if the check
/// could not run.
#[derive(Parser)]
struct Args {
    /// The log; its .head, .checkpoints and .anchors files must be next to it, and
    /// its .journal if there is one.
    log: PathBuf,
    /// Public key of the log (log.pub).
    #[arg(long)]
    public_key: PathBuf,
    /// Checkpoint stored outside this machine. Can be given more than once.
    #[arg(long)]
    anchor: Vec<PathBuf>,
    /// The witness's file, from whoever controls it. Every checkpoint has to be
    /// in it, and the log has to agree with all of it.
    #[arg(long)]
    witness: Option<PathBuf>,
    /// Root certificates of the timestamp authority in PEM, from the authority.
    /// Every checkpoint has to have a timestamp that leads to one of them.
    #[arg(long)]
    timestamp_ca: Option<PathBuf>,
    /// How many minutes after its checkpoint a timestamp may be made.
    #[arg(long, default_value_t = 10, requires = "timestamp_ca")]
    max_delay: u64,
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn main() -> ExitCode {
    let args = Args::parse();
    let prepare = || -> Result<_, Box<dyn Error>> {
        let key = read_verifying_key(&args.public_key)?;
        let anchors = args
            .anchor
            .iter()
            .map(|path| Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?))
            .collect::<Result<Vec<SignedSeal>, Box<dyn Error>>>()?;
        std::fs::metadata(&args.log)?;
        let witness = args.witness.as_deref().map(read).transpose()?;
        let authority = args.timestamp_ca.as_deref().map(read).transpose()?;
        let outside = Outside {
            witness: witness.map(String::from_utf8).transpose()?,
            authority: authority.map(|pem| Authority::from_pem(&pem)).transpose()?,
            max_delay_ms: args.max_delay.saturating_mul(60_000),
        };
        Ok((key, anchors, outside))
    };
    let (key, anchors, outside) = match prepare() {
        Ok(ready) => ready,
        Err(error) => {
            eprintln!("cannot verify: {error}");
            return ExitCode::from(2);
        }
    };
    match verify_anchored(&args.log, &key, &anchors, &outside) {
        Ok(found) => {
            let report = found.log;
            println!(
                "OK: {} events, {} checkpoints, {} anchors\nhead   {}\nmerkle {}",
                report.events,
                report.checkpoints,
                report.anchors,
                report.head_hash,
                report.merkle_root
            );
            for anchor in &found.anchors {
                print!(
                    "{}: {} checkpoints, up to event {} of {}",
                    anchor.anchor, anchor.checkpoints, anchor.events, report.events
                );
                match &anchor.stamped {
                    Some(time) => println!(", last stamped at {time}"),
                    None => println!(),
                }
            }
            for name in &found.unchecked {
                let how = match name.as_str() {
                    Witness::NAME => "; give --witness",
                    Timestamps::NAME => "; give --timestamp-ca",
                    _ => "",
                };
                println!("NOT CHECKED: receipts of {name:?}{how}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("NOT INTACT: {error}");
            ExitCode::FAILURE
        }
    }
}
