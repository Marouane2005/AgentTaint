//! Command line of the AgentTaint Gateway.

use agent_os_audit_log::{
    generate_key_pair, read_sealed_records, read_signing_key, read_verifying_key, sign_approval,
    verify_log,
};
use agent_os_contracts::{
    ApprovalClaims, ContractVersion, DecisionRecord, EventKind, SourceKind, Trust, Verdict,
};
use agent_os_gateway::{Config, HttpRequest, McpFirewall, Outcome, Route, explain, system_clock};
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use std::error::Error;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as Process, ExitCode, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};

/// Longer messages end the session instead of being buffered without limit.
const MAX_MESSAGE_BYTES: u64 = 16 << 20;

type Failure = Box<dyn Error + Send + Sync>;

/// Provenance firewall for AI-agent tool calls.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create keys and a starter configuration in a new directory.
    Init { dir: PathBuf },
    /// Run an MCP server behind the firewall, speaking MCP on stdio.
    Proxy {
        #[command(flatten)]
        session: Session,
        /// The server's command line, after `--`.
        #[arg(last = true, required = true)]
        server: Vec<String>,
    },
    /// Decide messages read from stdin, one JSON object per line, and print
    /// where each would go. Lines with "result" or "error" are server
    /// responses, {"http": {...}} is an HTTP request, the rest is client
    /// traffic. Exits with 1 if anything was not let through.
    Evaluate {
        #[command(flatten)]
        session: Session,
    },
    /// Show a held decision and, with --yes, approve it once.
    Approve {
        #[arg(long)]
        config: PathBuf,
        decision_id: String,
        /// The approver's private key. Keep it away from the gateway's host user.
        #[arg(long)]
        key: PathBuf,
        /// Public key of the audit log.
        #[arg(long)]
        log_public_key: PathBuf,
        /// Recorded in the audit log.
        #[arg(long)]
        approver: String,
        #[arg(long, default_value_t = 10)]
        minutes: u64,
        #[arg(long)]
        yes: bool,
    },
    /// Check an audit log. `agenttaint-verify` does the same without the rest
    /// of the gateway.
    Verify {
        log: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
    },
}

#[derive(Args)]
struct Session {
    #[arg(long)]
    config: PathBuf,
    /// What the user asked for. Values in it count as trusted, so it must come
    /// from the user and not from the agent.
    #[arg(long)]
    task: Option<String>,
    /// Session id; random unless given.
    #[arg(long)]
    session: Option<String>,
}

impl Session {
    fn open(&self) -> Result<McpFirewall, Failure> {
        let id = match &self.session {
            Some(id) => id.clone(),
            None => {
                let mut bytes = [0u8; 8];
                getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
                hex::encode(bytes)
            }
        };
        let mut firewall = McpFirewall::open(&Config::load(&self.config)?, &id)?;
        if let Some(task) = &self.task {
            let (source, trust) = (SourceKind::UserInstruction, Trust::Trusted);
            firewall.gateway().observe(&id, source, trust, "task", task.clone())?;
        }
        Ok(firewall)
    }
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Init { dir } => init(&dir),
        Command::Proxy { session, server } => proxy(&session, &server),
        Command::Evaluate { session } => evaluate(&session),
        Command::Approve { config, decision_id, key, log_public_key, approver, minutes, yes } => {
            let claims = |record: &DecisionRecord| ApprovalClaims {
                contract_version: ContractVersion::CURRENT,
                decision_id: record.decision.decision_id.clone(),
                action_digest: record.decision.action_digest.clone(),
                session_id: record.action.session_id.clone(),
                approver: approver.clone(),
                expires_at_ms: system_clock().saturating_add(minutes.saturating_mul(60_000)),
            };
            approve(&config, &decision_id, &key, &log_public_key, yes, claims)
        }
        Command::Verify { log, public_key } => verify(&log, &public_key),
    };
    result.unwrap_or_else(|error| {
        eprintln!("agenttaint-gateway: {error}");
        ExitCode::from(2)
    })
}

fn init(dir: &Path) -> Result<ExitCode, Failure> {
    std::fs::create_dir_all(dir)?;
    generate_key_pair(dir, "log")?;
    generate_key_pair(dir, "approver")?;
    let config = Config::starter();
    std::fs::create_dir(dir.join(&config.approvals_dir))?;
    let path = dir.join("agenttaint.json");
    std::fs::write(&path, format!("{}\n", serde_json::to_string_pretty(&config)?))?;
    println!("Wrote {}", path.display());
    println!("Move approver.key to where only the approver can read it.");
    Ok(ExitCode::SUCCESS)
}

fn evaluate(session: &Session) -> Result<ExitCode, Failure> {
    let mut firewall = session.open()?;
    let mut all_passed = true;
    for line in io::stdin().lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let parsed: Value = serde_json::from_str(&line).unwrap_or_default();
        let shown = if let Some(http) = parsed.get("http") {
            let request: HttpRequest = serde_json::from_value(http.clone())?;
            let (agent, id) =
                (Config::load(&session.config)?.agent_id, firewall.session_id().to_owned());
            let outcome = firewall.gateway().authorize_http(&agent, &id, &request, None)?;
            all_passed &= matches!(outcome, Outcome::Released(_));
            json!({ "decision": outcome.decision() })
        } else {
            let from_server = parsed.get("result").or(parsed.get("error")).is_some();
            let route = match from_server {
                true => firewall.from_server(&line),
                false => firewall.from_client(&line),
            };
            all_passed &= matches!(route, Route::Forward(_));
            let message = |text: &str| serde_json::from_str::<Value>(text).unwrap_or_default();
            match &route {
                Route::Forward(text) => json!({ "forward": message(text) }),
                Route::Reply(text) => json!({ "reply": message(text) }),
                Route::Drop => json!({ "drop": true }),
            }
        };
        println!("{shown}");
    }
    Ok(if all_passed { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

/// Next line, or `None` at the end of the stream.
fn read_message(reader: &mut impl BufRead) -> io::Result<Option<String>> {
    let mut line = Vec::new();
    reader.by_ref().take(MAX_MESSAGE_BYTES).read_until(b'\n', &mut line)?;
    if line.len() as u64 == MAX_MESSAGE_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message is too large"));
    }
    // Invalid UTF-8 becomes text that does not parse, and is refused as such.
    Ok((!line.is_empty()).then(|| String::from_utf8_lossy(&line).into_owned()))
}

fn respond(text: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "{text}")?;
    out.flush()
}

fn lock(firewall: &Mutex<McpFirewall>) -> Result<MutexGuard<'_, McpFirewall>, Failure> {
    // A panic while deciding leaves the state suspect; stop instead of going on.
    firewall.lock().map_err(|_| "the firewall failed; stopping".into())
}

fn proxy(session: &Session, server: &[String]) -> Result<ExitCode, Failure> {
    let firewall = Arc::new(Mutex::new(session.open()?));
    let (program, arguments) = server.split_first().ok_or("no server command given")?;
    let mut child = Process::new(program)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start {program}: {e}"))?;
    let to_server = child.stdin.take().ok_or("server has no stdin")?;
    let from_server = child.stdout.take().ok_or("server has no stdout")?;

    // The session lasts as long as the server's output, so the client side runs
    // on its own thread. When it ends, dropping `to_server` tells the server to
    // finish; its last answers still pass through the firewall.
    let requests = Arc::clone(&firewall);
    std::thread::spawn(move || {
        if let Err(error) = relay_requests(&requests, to_server) {
            eprintln!("agenttaint-gateway: {error}");
            std::process::exit(2);
        }
    });
    if let Err(error) = relay_responses(&firewall, from_server) {
        child.kill()?;
        return Err(error);
    }
    let status = child.wait()?;
    Ok(status.code().and_then(|c| u8::try_from(c).ok()).map_or(ExitCode::FAILURE, ExitCode::from))
}

fn relay_requests(firewall: &Mutex<McpFirewall>, mut to_server: impl Write) -> Result<(), Failure> {
    let mut reader = io::stdin().lock();
    while let Some(message) = read_message(&mut reader)? {
        if message.trim().is_empty() {
            continue;
        }
        let route = lock(firewall)?.from_client(&message);
        match route {
            Route::Forward(text) => {
                writeln!(to_server, "{text}")?;
                to_server.flush()?;
            }
            Route::Reply(text) => respond(&text)?,
            Route::Drop => {}
        }
    }
    Ok(())
}

fn relay_responses(firewall: &Mutex<McpFirewall>, from_server: impl Read) -> Result<(), Failure> {
    let mut reader = BufReader::new(from_server);
    while let Some(message) = read_message(&mut reader)? {
        if message.trim().is_empty() {
            continue;
        }
        let route = lock(firewall)?.from_server(&message);
        if let Route::Forward(text) = route {
            respond(&text)?;
        }
    }
    Ok(())
}

fn approve(
    config: &Path,
    decision_id: &str,
    key: &Path,
    log_public_key: &Path,
    yes: bool,
    claims: impl Fn(&DecisionRecord) -> ApprovalClaims,
) -> Result<ExitCode, Failure> {
    let config = Config::load(config)?;
    let mut found: Option<DecisionRecord> = None;
    let mut used = false;
    read_sealed_records(&config.audit_log, &read_verifying_key(log_public_key)?, |record| {
        if record.event.decision_id.as_deref() == Some(decision_id) {
            match record.event.kind {
                EventKind::Decision => found = serde_json::from_str(record.payload.get()).ok(),
                EventKind::ApprovalConsumed => used = true,
                EventKind::InputObserved | EventKind::LogRecovered => {}
            }
        }
    })?;
    let record = found
        .filter(|r| r.decision.verdict == Verdict::Confirm && !used)
        .ok_or("no held decision with this id")?;
    eprintln!("{} {}", record.action.agent_id, record.action.target);
    for (name, argument) in &record.action.arguments {
        eprintln!("  {name} = {}", argument.value);
    }
    eprintln!("{}", explain(&record.decision));
    if !yes {
        eprintln!("Not approved. Repeat with --yes to approve this exact action once.");
        return Ok(ExitCode::FAILURE);
    }
    let token = sign_approval(&claims(&record), &read_signing_key(key)?)?;
    let name = format!("{}.token", record.decision.decision_id);
    std::fs::write(config.approvals_dir.join(name), &token)?;
    println!("{token}");
    Ok(ExitCode::SUCCESS)
}

fn verify(log: &Path, public_key: &Path) -> Result<ExitCode, Failure> {
    match verify_log(log, &read_verifying_key(public_key)?, &[]) {
        Ok(report) => {
            println!("{}", serde_json::to_string(&report)?);
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => {
            eprintln!("NOT INTACT: {error}");
            Ok(ExitCode::FAILURE)
        }
    }
}
