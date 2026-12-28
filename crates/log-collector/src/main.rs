//! Collects the logs of many gateways in one place.

use agent_os_audit_log::read_verifying_key;
use agent_os_log_collector::{CollectError, Copy, send};
use clap::{Parser, Subcommand};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Task,
}

#[derive(Subcommand)]
enum Task {
    /// Runs on the machine of a gateway: writes a log to stdout, from the byte
    /// whose number is on stdin.
    Send { log: PathBuf },
    /// Fetches every log in the configuration, checks that it continues the
    /// copy, and prints a line of JSON for each. Exits with 1 if one was
    /// tampered with, and with 2 if one could not be fetched or stored.
    Collect {
        config: PathBuf,
        /// Fetch again after this many seconds, forever.
        #[arg(long)]
        every: Option<u64>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    /// Gets a folder for each log.
    store: PathBuf,
    logs: BTreeMap<String, Source>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    public_key: PathBuf,
    /// Runs `agenttaint-collector send LOG` where the log is.
    command: Vec<String>,
}

fn main() -> ExitCode {
    let done = match Cli::parse().command {
        Task::Send { log } => send(&log, std::io::stdin().lock(), std::io::stdout().lock())
            .map(|()| ExitCode::SUCCESS)
            .map_err(Into::into),
        Task::Collect { config, every } => collect(&config, every.map(Duration::from_secs)),
    };
    done.unwrap_or_else(|error| {
        eprintln!("agenttaint-collector: {error}");
        ExitCode::from(2)
    })
}

fn collect(path: &Path, every: Option<Duration>) -> Result<ExitCode, Box<dyn Error>> {
    let config: Config = serde_json::from_str(&std::fs::read_to_string(path)?)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let base = path.parent().unwrap_or(Path::new("."));
    let mut copies = Vec::new();
    for (name, source) in config.logs {
        // It becomes the name of a folder.
        let is_plain = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
        if name.is_empty() || !name.chars().all(is_plain) {
            return Err(format!("{name:?} is no name: only letters, digits, - and _").into());
        }
        let key = read_verifying_key(&base.join(&source.public_key))?;
        let copy = Copy::open(&base.join(&config.store).join(&name), key)
            .map_err(|e| format!("{name}: {e}"))?;
        copies.push((name, copy, source.command));
    }
    // One thread each, so that a slow machine does not hold up the others.
    std::thread::scope(|scope| {
        let threads: Vec<_> = copies
            .into_iter()
            .map(|(name, mut copy, command)| {
                scope.spawn(move || {
                    loop {
                        let mut result = copy.fetch(&command);
                        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
                        let now = u64::try_from(now.as_millis()).unwrap_or(u64::MAX);
                        let noted = copy.note(&result, now);
                        if result.is_ok() {
                            result = noted.and(result);
                        }
                        println!("{}", report(&name, &result));
                        let Some(pause) = every else { break exit_code(&result) };
                        std::thread::sleep(pause);
                    }
                })
            })
            .collect();
        // Tampering is worse than anything else.
        let codes = threads.into_iter().map(|thread| thread.join().unwrap_or(2));
        let worst = codes.max_by_key(|code| [0, 2, 1].iter().position(|c| c == code));
        Ok(ExitCode::from(worst.unwrap_or(0)))
    })
}

fn exit_code(result: &Result<agent_os_log_collector::Received, CollectError>) -> u8 {
    match result {
        Ok(_) => 0,
        Err(CollectError::Tampered(_) | CollectError::Damaged(_)) => 1,
        Err(_) => 2,
    }
}

fn report(name: &str, result: &Result<agent_os_log_collector::Received, CollectError>) -> Value {
    let status = ["ok", "tampered", "failed"].get(usize::from(exit_code(result)));
    match result {
        Ok(got) => json!({"log": name, "status": status, "events": got.events, "new": got.new}),
        Err(error) => json!({"log": name, "status": status, "error": error.to_string()}),
    }
}
