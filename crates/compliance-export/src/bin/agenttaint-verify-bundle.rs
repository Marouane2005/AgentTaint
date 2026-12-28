//! Offline verifier of compliance bundles.

use agent_os_audit_log::read_verifying_key;
use agent_os_compliance_export::verify;
use clap::Parser;
use std::{path::PathBuf, process::ExitCode};

/// Checks a bundle made by `agenttaint-gateway export`: its signature, its
/// files, both logs, and that everything else in it says what the logs say.
/// Exits with 0 if all of it holds, 1 if not, 2 if the check could not run.
#[derive(Parser)]
struct Args {
    /// The folder.
    bundle: PathBuf,
    /// Public key of the approver (approver.pub), from a source you trust.
    #[arg(long)]
    approver_public_key: PathBuf,
    /// Public key of the gateway's log (log.pub), from a source you trust.
    #[arg(long)]
    log_public_key: PathBuf,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let keys = read_verifying_key(&args.approver_public_key)
        .and_then(|approver| Ok((approver, read_verifying_key(&args.log_public_key)?)));
    let (approver, log) = match keys {
        Ok(keys) => keys,
        Err(error) => {
            eprintln!("cannot verify: {error}");
            return ExitCode::from(2);
        }
    };
    if let Err(error) = args.bundle.read_dir() {
        eprintln!("cannot verify: {}: {error}", args.bundle.display());
        return ExitCode::from(2);
    }
    match verify(&args.bundle, &approver, &log) {
        Ok(manifest) => {
            println!("OK: made by {} at {} ms", manifest.created_by, manifest.created_ms);
            for log in &manifest.contents.logs {
                println!("{}: {} events, head {}", log.file, log.events, log.head_hash);
            }
            for (digest, policy) in &manifest.contents.policies {
                println!("policy {digest}: {} decisions", policy.decisions);
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("NOT INTACT: {error}");
            ExitCode::FAILURE
        }
    }
}
