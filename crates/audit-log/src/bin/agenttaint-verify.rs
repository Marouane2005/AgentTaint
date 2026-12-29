//! Offline audit log verifier. Needs only the log files and the public key.

use agent_os_audit_log::{SignedSeal, read_verifying_key, verify_log};
use clap::Parser;
use std::{error::Error, path::PathBuf, process::ExitCode};

/// Checks an AgentTaint audit log for modified, deleted, reordered, inserted
/// or cut-off events. Exits with 0 if it is intact, 1 if not, 2 if the check
/// could not run.
#[derive(Parser)]
struct Args {
    /// The log; its .head and .checkpoints files must be next to it, and its
    /// .journal if there is one.
    log: PathBuf,
    /// Public key of the log (log.pub).
    #[arg(long)]
    public_key: PathBuf,
    /// Checkpoint stored outside this machine. Can be given more than once.
    #[arg(long)]
    anchor: Vec<PathBuf>,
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
        Ok((key, anchors))
    };
    let (key, anchors) = match prepare() {
        Ok(ready) => ready,
        Err(error) => {
            eprintln!("cannot verify: {error}");
            return ExitCode::from(2);
        }
    };
    match verify_log(&args.log, &key, &anchors) {
        Ok(report) => {
            println!(
                "OK: {} events, {} checkpoints, {} anchors\nhead   {}\nmerkle {}",
                report.events,
                report.checkpoints,
                report.anchors,
                report.head_hash,
                report.merkle_root
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("NOT INTACT: {error}");
            ExitCode::FAILURE
        }
    }
}
