//! Command line of the AgentTaint Gateway.

use agent_os_audit_log::{generate_key_pair, read_signing_key, read_verifying_key, verify_log};
use agent_os_capabilities::{Chain, delegate, ids, issue, revoke};
use agent_os_contracts::{
    CapabilityBudget, CapabilityClaims, ContractVersion, OperationKind, ResourceScope, SourceKind,
    Trust,
};
use agent_os_gateway::agents::Agents;
use agent_os_gateway::dashboard::Dashboard;
use agent_os_gateway::egress::Egress;
use agent_os_gateway::fleet::{self, Fleet};
use agent_os_gateway::interceptors::Interceptors;
use agent_os_gateway::mcp_http::{McpHttp, bind};
use agent_os_gateway::replay::Replay;
use agent_os_gateway::workspace::{self, Workspace};
use agent_os_gateway::{
    Approver, Config, HttpRequest, McpFirewall, Outcome, Resolution, Route, anchor, apply, explain,
    system_clock,
};
use clap::{Args, Parser, Subcommand};
use serde::Deserialize;
use serde_json::{Value, json};
use std::error::Error;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command as Process, ExitCode, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use url::Url;

/// Longer messages end the session instead of being buffered without limit.
const MAX_MESSAGE_BYTES: u64 = 16 << 20;
/// A request of the fleet page that is longer does not verify.
const MAX_REQUEST_BYTES: u64 = 128 << 10;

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
        #[command(flatten)]
        beside: Beside,
        /// The server's command line, after `--`.
        #[arg(last = true, required = true)]
        server: Vec<String>,
    },
    /// Run an MCP server behind the firewall, speaking MCP over Streamable
    /// HTTP at http://LISTEN/mcp.
    ServeMcp {
        #[command(flatten)]
        session: Session,
        /// Loopback address to listen on.
        #[arg(long, default_value = "127.0.0.1:8808")]
        listen: SocketAddr,
        /// The server's MCP endpoint.
        #[arg(long)]
        upstream: Url,
        #[command(flatten)]
        beside: Beside,
    },
    /// Run a forward proxy for the agent's own HTTP and HTTPS traffic. Point
    /// HTTP_PROXY and HTTPS_PROXY at it.
    Egress {
        #[command(flatten)]
        session: Session,
        /// Loopback address to listen on.
        #[arg(long, default_value = "127.0.0.1:8809")]
        listen: SocketAddr,
    },
    /// Run commands and open files for the agent, in the workspace of the
    /// configuration. Give the socket to `agenttaint-sh`.
    Workspace {
        #[command(flatten)]
        session: Session,
        /// Unix socket to create.
        #[arg(long)]
        listen: PathBuf,
    },
    /// Serve several agents that share a session. Over the socket they start
    /// others, send each other messages and use the workspace, each with its
    /// own capability.
    Agents {
        #[command(flatten)]
        session: Session,
        /// Unix socket to create.
        #[arg(long)]
        listen: PathBuf,
    },
    /// Decide for interceptors of your own: programs that sit in front of
    /// something else agents act on, and ask over the socket. docs/PLUGINS.md
    /// describes what they send.
    Interceptors {
        #[command(flatten)]
        session: Session,
        /// Unix socket to create.
        #[arg(long)]
        listen: PathBuf,
    },
    /// Decide messages read from stdin, one JSON object per line, and print
    /// where each would go. Lines with "result" or "error" are server
    /// responses, {"http": {...}} is an HTTP request, {"redirect": {...}} an
    /// answer to one that points elsewhere, {"workspace": {...}} a command or
    /// file access, {"observe": {...}} content the agent has read, the rest is
    /// client traffic. Exits with 1 if anything was not
    /// let through.
    Evaluate {
        #[command(flatten)]
        session: Session,
    },
    /// Show a held decision and, with --yes, approve it once or, with --deny,
    /// refuse it for the rest of its session.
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
        #[arg(long, conflicts_with = "yes")]
        deny: bool,
    },
    /// End a session for good. Whatever its agents still ask for is refused.
    Stop {
        #[arg(long)]
        config: PathBuf,
        session: String,
        /// The approver's private key.
        #[arg(long)]
        key: PathBuf,
        /// Recorded in the approver's log.
        #[arg(long)]
        approver: String,
    },
    /// Make every recorded decision again and compare it with the log, byte by
    /// byte. Exits with 1 at the first difference.
    Replay {
        /// The audit log; its .head and .checkpoints files must be next to it.
        log: PathBuf,
        /// The file named by `recording` in the configuration.
        #[arg(long)]
        recording: PathBuf,
        /// Public key of the log (log.pub).
        #[arg(long)]
        public_key: PathBuf,
        /// Print what was asked and what was known at this event, as JSON.
        #[arg(long)]
        at: Option<u64>,
        /// Also list the verdicts that the policy in this configuration would
        /// change.
        #[arg(long, conflicts_with = "at")]
        compare: Option<PathBuf>,
    },
    /// Write both logs into a new folder that `agenttaint-verify-bundle` checks
    /// offline, with the policies used and the events in CEF and ECS for a SIEM.
    Export {
        #[arg(long)]
        config: PathBuf,
        /// The approver's private key. It signs the bundle.
        #[arg(long)]
        key: PathBuf,
        /// Public key of the audit log.
        #[arg(long)]
        log_public_key: PathBuf,
        /// Recorded in the approver's log and in the bundle.
        #[arg(long)]
        approver: String,
        /// The folder to create.
        folder: PathBuf,
    },
    /// Serve a local web page with live decisions, held actions to approve or
    /// deny, agents and their budgets, the policy, the sandbox and replays.
    /// Prints the address to open.
    Dashboard {
        #[arg(long)]
        config: PathBuf,
        /// The approver's private key. It stays in this process.
        #[arg(long)]
        key: PathBuf,
        /// Public key of the audit log.
        #[arg(long)]
        log_public_key: PathBuf,
        /// Recorded with every answer.
        #[arg(long)]
        approver: String,
        /// How long an approval is good for.
        #[arg(long, default_value_t = 10)]
        minutes: u64,
        /// Loopback address to listen on.
        #[arg(long, default_value = "127.0.0.1:8810")]
        listen: SocketAddr,
    },
    /// Look at many gateways and tenants on one page, from the logs that
    /// `agenttaint-collector` keeps on this machine.
    Fleet {
        #[command(subcommand)]
        action: FleetAction,
    },
    /// Say what an agent may do: issue, delegate or revoke a capability.
    Capability {
        #[command(subcommand)]
        action: CapabilityAction,
    },
    /// Anchor everything in the audit log now, with `anchoring` in the
    /// configuration. For the end of a session: a gateway that runs anchors on
    /// its own, and one that starts anchors what the last one left.
    Anchor {
        #[arg(long)]
        config: PathBuf,
    },
    /// Check an audit log. `agenttaint-verify` does the same without the rest
    /// of the gateway, and also checks its anchors.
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
    /// The agent's capability, as `capability issue` or `delegate` printed it.
    /// It names the session, so `--session` has to be given too.
    #[arg(long, requires = "session")]
    capability: Option<PathBuf>,
}

#[derive(Subcommand)]
enum FleetAction {
    /// Create the page's keys, `fleet.key` and `fleet.pub`, and a starter
    /// `fleet.json`.
    Init { dir: PathBuf },
    /// Serve the page on this machine. Prints the address to open. Who may see
    /// which tenant is kept in `control.log`, next to the configuration.
    Serve {
        #[arg(long)]
        config: PathBuf,
        /// The page's private key. It stays in this process.
        #[arg(long)]
        key: PathBuf,
        /// Recorded with everything that you do there.
        #[arg(long)]
        operator: String,
        /// Loopback address to listen on.
        #[arg(long, default_value = "127.0.0.1:8811")]
        listen: SocketAddr,
    },
    /// Runs on the machine of a gateway: reads one request of the fleet page
    /// from stdin, carries it out if `fleet` in the configuration lets it, and
    /// prints the signed answer.
    Apply {
        #[arg(long)]
        config: PathBuf,
        /// The approver's private key. It stays on this machine.
        #[arg(long)]
        key: PathBuf,
        /// Public key of the audit log.
        #[arg(long)]
        log_public_key: PathBuf,
        /// How long an approval is good for.
        #[arg(long, default_value_t = 10)]
        minutes: u64,
    },
}

#[derive(Subcommand)]
enum CapabilityAction {
    /// Create the issuer's keys, `issuer.key` and `issuer.pub`.
    Init { dir: PathBuf },
    /// Print a capability for an agent.
    Issue {
        /// The issuer's private key.
        #[arg(long)]
        key: PathBuf,
        #[command(flatten)]
        grant: Grant,
    },
    /// Print a capability that grants part of another one.
    Delegate {
        /// The issuer's private key.
        #[arg(long)]
        key: PathBuf,
        /// The capability to take it from.
        #[arg(long)]
        from: PathBuf,
        #[command(flatten)]
        grant: Grant,
    },
    /// Take back a capability and everything delegated from it.
    Revoke {
        /// The issuer's private key.
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        config: PathBuf,
        id: String,
    },
}

#[derive(Args)]
struct Grant {
    /// The agent it is for.
    #[arg(long)]
    agent: String,
    /// The session it is for.
    #[arg(long)]
    session: String,
    /// `mcp_tool`, `http_request`, `shell_exec`, `file_open`, `file_write`,
    /// `ipc_send` or `agent_spawn`. Can be repeated.
    #[arg(long = "operation", required = true, value_parser = operation)]
    operations: Vec<OperationKind>,
    /// Tool, agent, address, file or folder; everything that starts with it if it ends
    /// in `*`. Can be repeated.
    #[arg(long = "resource", required = true)]
    resources: Vec<String>,
    /// Actions it is good for.
    #[arg(long, default_value_t = 100)]
    calls: u64,
    /// How many capabilities can be delegated from it.
    #[arg(long, default_value_t = 0)]
    children: u32,
    /// A delegated capability ends with the one it comes from at the latest.
    #[arg(long, default_value_t = 60)]
    minutes: u64,
}

fn operation(name: &str) -> Result<OperationKind, String> {
    serde_json::from_value(name.into()).map_err(|_| "unknown operation".to_owned())
}

/// Other ways to act that count as part of the same session.
#[derive(Args)]
struct Beside {
    /// Also run the egress proxy, on this loopback address.
    #[arg(long)]
    egress: Option<SocketAddr>,
    /// Also run commands and open files in the workspace, through this Unix
    /// socket.
    #[arg(long)]
    workspace: Option<PathBuf>,
    /// Also serve other agents of the session, through this Unix socket.
    #[arg(long)]
    agents: Option<PathBuf>,
    /// Also decide for interceptors of your own, through this Unix socket.
    #[arg(long)]
    interceptors: Option<PathBuf>,
}

impl Beside {
    fn start(&self, session: &Session, firewall: &Arc<Mutex<McpFirewall>>) -> Result<(), Failure> {
        if let Some(listen) = self.egress {
            std::thread::spawn(start_egress(session, listen, firewall)?);
        }
        if let Some(listen) = &self.workspace {
            std::thread::spawn(start_workspace(session, listen, firewall)?);
        }
        if let Some(listen) = &self.agents {
            std::thread::spawn(start_agents(session, listen, firewall)?);
        }
        if let Some(listen) = &self.interceptors {
            std::thread::spawn(start_interceptors(listen, firewall)?);
        }
        Ok(())
    }
}

impl Session {
    fn open(&self) -> Result<McpFirewall, Failure> {
        let id = match &self.session {
            Some(id) => id.clone(),
            None => random_id()?,
        };
        let mut firewall = McpFirewall::open(&Config::load(&self.config)?, &id)?;
        if let Some(file) = &self.capability {
            firewall.gateway().present(read_chain(file)?);
        }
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
        Command::Proxy { session, beside, server } => proxy(&session, &beside, &server),
        Command::ServeMcp { session, listen, upstream, beside } => {
            serve_mcp(&session, listen, upstream, &beside)
        }
        Command::Egress { session, listen } => session
            .open()
            .and_then(|firewall| start_egress(&session, listen, &Arc::new(Mutex::new(firewall))))
            .and_then(|serve| serve().map(|()| ExitCode::SUCCESS)),
        Command::Workspace { session, listen } => session
            .open()
            .and_then(|firewall| {
                start_workspace(&session, &listen, &Arc::new(Mutex::new(firewall)))
            })
            .and_then(|serve| serve().map(|()| ExitCode::SUCCESS)),
        Command::Agents { session, listen } => session
            .open()
            .and_then(|firewall| start_agents(&session, &listen, &Arc::new(Mutex::new(firewall))))
            .and_then(|serve| serve().map(|()| ExitCode::SUCCESS)),
        Command::Interceptors { session, listen } => session
            .open()
            .and_then(|firewall| start_interceptors(&listen, &Arc::new(Mutex::new(firewall))))
            .and_then(|serve| serve().map(|()| ExitCode::SUCCESS)),
        Command::Stop { config, session, key, approver } => {
            stop(&config, &session, &key, &approver)
        }
        Command::Replay { log, recording, public_key, at, compare } => {
            replay(&log, &recording, &public_key, at, compare.as_deref())
        }
        Command::Evaluate { session } => evaluate(&session),
        Command::Approve {
            config,
            decision_id,
            key,
            log_public_key,
            approver,
            minutes,
            yes,
            deny,
        } => {
            let time = Duration::from_secs(minutes.saturating_mul(60));
            let answer = match (yes, deny) {
                (true, _) => Some(Resolution::Approve(time)),
                (_, true) => Some(Resolution::Deny),
                _ => None,
            };
            approver_for(&config, &key, &log_public_key, &approver)
                .and_then(|approver| approve(&approver, &decision_id, answer))
        }
        Command::Dashboard { config, key, log_public_key, approver, minutes, listen } => {
            let time = Duration::from_secs(minutes.saturating_mul(60));
            approver_for(&config, &key, &log_public_key, &approver)
                .and_then(|approver| dashboard(&config, approver, time, listen))
        }
        Command::Fleet { action: FleetAction::Init { dir } } => {
            fleet::init(&dir).map(|()| ExitCode::SUCCESS)
        }
        Command::Fleet { action: FleetAction::Serve { config, key, operator, listen } } => {
            serve_fleet(&config, &key, &operator, listen)
        }
        Command::Fleet { action: FleetAction::Apply { config, key, log_public_key, minutes } } => {
            let time = Duration::from_secs(minutes.saturating_mul(60));
            approver_for(&config, &key, &log_public_key, "fleet")
                .and_then(|approver| apply_for_fleet(&config, &approver, time))
        }
        Command::Export { config, key, log_public_key, approver, folder } => {
            approver_for(&config, &key, &log_public_key, &approver)
                .and_then(|approver| export(&approver, &folder))
        }
        Command::Capability { action } => capability(action),
        Command::Anchor { config } => anchor_log(&config),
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

fn random_id() -> Result<String, Failure> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
    Ok(hex::encode(bytes))
}

fn read_chain(path: &Path) -> Result<Chain, Failure> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?)
}

fn capability(action: CapabilityAction) -> Result<ExitCode, Failure> {
    let claims = |grant: Grant, parents: Vec<String>| -> Result<CapabilityClaims, Failure> {
        Ok(CapabilityClaims {
            contract_version: ContractVersion::CURRENT,
            issuer: "operator".into(),
            subject_agent: grant.agent,
            session_id: grant.session,
            operations: grant.operations,
            resources: grant.resources.into_iter().map(ResourceScope).collect(),
            budget: CapabilityBudget { max_calls: grant.calls, max_children: grant.children },
            expires_at_ms: system_clock().saturating_add(grant.minutes.saturating_mul(60_000)),
            revocation_id: random_id()?,
            parents,
        })
    };
    let chain = match action {
        CapabilityAction::Init { dir } => {
            generate_key_pair(&dir, "issuer")?;
            println!("Move issuer.key to where no agent can read it.");
            return Ok(ExitCode::SUCCESS);
        }
        CapabilityAction::Revoke { key, config, id } => {
            let text = revoke(&id, &read_signing_key(&key)?)?;
            let config = Config::load(&config)?;
            let folder = config.capabilities.ok_or("the configuration has no capabilities")?;
            let path = folder.revocations_dir.join(format!("{id}.revoked"));
            std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
            return Ok(ExitCode::SUCCESS);
        }
        CapabilityAction::Issue { key, grant } => {
            issue(claims(grant, Vec::new())?, &read_signing_key(&key)?)?
        }
        CapabilityAction::Delegate { key, from, grant } => {
            let parent = read_chain(&from)?;
            let mut claims = claims(grant, ids(&parent))?;
            if let Some(last) = parent.last() {
                claims.expires_at_ms = claims.expires_at_ms.min(last.claims.expires_at_ms);
            }
            delegate(&parent, claims, &read_signing_key(&key)?)?
        }
    };
    println!("{}", serde_json::to_string(&chain)?);
    Ok(ExitCode::SUCCESS)
}

/// An `observe` line of `evaluate`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observed {
    source: SourceKind,
    trust: Trust,
    origin: String,
    content: String,
}

/// A `redirect` line of `evaluate`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Redirect {
    from: HttpRequest,
    location: String,
}

fn parse<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T, Failure> {
    Ok(T::deserialize(value)?)
}

fn evaluate(session: &Session) -> Result<ExitCode, Failure> {
    let mut firewall = session.open()?;
    let root = Config::load(&session.config)?.workspace.map(|w| w.root);
    let mut all_passed = true;
    for line in io::stdin().lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let parsed: Value = serde_json::from_str(&line).unwrap_or_default();
        let shown = if let Some(action) = parsed.get("http").or(parsed.get("redirect")) {
            let (agent, id) = (firewall.agent_id().to_owned(), firewall.session_id().to_owned());
            let gateway = firewall.gateway();
            let outcome = if parsed.get("http").is_some() {
                parse(action).and_then(|request: HttpRequest| {
                    Ok(gateway.authorize_http(&agent, &id, &request, None)?)
                })
            } else {
                parse(action).and_then(|Redirect { from, location }| {
                    Ok(gateway.authorize_redirect(&agent, &id, &from, &location, None)?)
                })
            };
            all_passed &= matches!(outcome, Ok(Outcome::Released(_)));
            match outcome {
                Ok(outcome) => json!({ "decision": outcome.decision() }),
                Err(error) => json!({ "error": error.to_string() }),
            }
        } else if let Some(asked) = parsed.get("workspace") {
            let (agent, id) = (firewall.agent_id().to_owned(), firewall.session_id().to_owned());
            let outcome = parse(asked).and_then(|request| {
                let root = root.as_deref().ok_or("the configuration has no workspace")?;
                Ok(firewall.gateway().authorize_workspace(&agent, &id, root, &request)?)
            });
            all_passed &= matches!(outcome, Ok(Outcome::Released(_)));
            match outcome {
                Ok(outcome) => json!({ "decision": outcome.decision() }),
                Err(error) => json!({ "error": error.to_string() }),
            }
        } else if let Some(observed) = parsed.get("observe") {
            let id = firewall.session_id().to_owned();
            let span = parse(observed).and_then(|Observed { source, trust, origin, content }| {
                Ok(firewall.gateway().observe(&id, source, trust, &origin, content)?)
            });
            all_passed &= span.is_ok();
            match span {
                Ok(span) => json!({ "span": span }),
                Err(error) => json!({ "error": error.to_string() }),
            }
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

/// Binds the egress proxy now, so that a taken port is an error at start, and
/// returns what runs it.
fn start_egress(
    session: &Session,
    listen: SocketAddr,
    firewall: &Arc<Mutex<McpFirewall>>,
) -> Result<impl FnOnce() -> Result<(), Failure> + Send + use<>, Failure> {
    let listener = bind(listen)?;
    let allow_internal = Config::load(&session.config)?.egress_allow_internal;
    // Standard output may carry MCP messages.
    eprintln!("Egress proxy on http://{}", listener.local_addr()?);
    let firewall = Arc::clone(firewall);
    Ok(move || Ok(Egress::serve(&listener, firewall, allow_internal)?))
}

/// [`start_egress`] for the workspace.
fn start_workspace(
    session: &Session,
    listen: &Path,
    firewall: &Arc<Mutex<McpFirewall>>,
) -> Result<impl FnOnce() -> Result<(), Failure> + Send + use<>, Failure> {
    let config = Config::load(&session.config)?;
    let sandbox = config.sandbox(&std::env::current_exe()?);
    let workspace = Workspace::new(&config, Arc::clone(firewall), sandbox)
        .map_err(|e| format!("no workspace: {e}"))?;
    let listener = workspace::bind(listen).map_err(|e| format!("{}: {e}", listen.display()))?;
    eprintln!("Workspace on {}", listen.display());
    Ok(move || Ok(workspace.serve(&listener)?))
}

/// [`start_egress`] for the agents of the session.
fn start_agents(
    session: &Session,
    listen: &Path,
    firewall: &Arc<Mutex<McpFirewall>>,
) -> Result<impl FnOnce() -> Result<(), Failure> + Send + use<>, Failure> {
    let config = Config::load(&session.config)?;
    let sandbox = config.sandbox(&std::env::current_exe()?);
    let agents = Agents::new(&config, Arc::clone(firewall), sandbox)?;
    let listener = workspace::bind(listen).map_err(|e| format!("{}: {e}", listen.display()))?;
    eprintln!("Agents on {}", listen.display());
    Ok(move || Ok(agents.serve(&listener)?))
}

/// [`start_egress`] for the interceptors of the session.
fn start_interceptors(
    listen: &Path,
    firewall: &Arc<Mutex<McpFirewall>>,
) -> Result<impl FnOnce() -> Result<(), Failure> + Send + use<>, Failure> {
    let interceptors = Interceptors::new(Arc::clone(firewall));
    let listener = workspace::bind(listen).map_err(|e| format!("{}: {e}", listen.display()))?;
    eprintln!("Interceptors on {}", listen.display());
    Ok(move || Ok(interceptors.serve(&listener)?))
}

fn serve_mcp(
    session: &Session,
    listen: SocketAddr,
    upstream: Url,
    beside: &Beside,
) -> Result<ExitCode, Failure> {
    let listener = bind(listen)?;
    let firewall = Arc::new(Mutex::new(session.open()?));
    beside.start(session, &firewall)?;
    eprintln!("MCP on http://{}/mcp", listener.local_addr()?);
    McpHttp::serve(&listener, upstream, firewall)?;
    Ok(ExitCode::SUCCESS)
}

fn proxy(session: &Session, beside: &Beside, server: &[String]) -> Result<ExitCode, Failure> {
    let firewall = Arc::new(Mutex::new(session.open()?));
    beside.start(session, &firewall)?;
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

fn approver_for(
    config: &Path,
    key: &Path,
    log_public_key: &Path,
    name: &str,
) -> Result<Approver, Failure> {
    let log_key = read_verifying_key(log_public_key)?;
    Ok(Approver::new(&Config::load(config)?, read_signing_key(key)?, log_key, name))
}

fn stop(config: &Path, session: &str, key: &Path, name: &str) -> Result<ExitCode, Failure> {
    let key = read_signing_key(key)?;
    let log_key = key.verifying_key();
    // Only the approver's own log is used here.
    Approver::new(&Config::load(config)?, key, log_key, name).stop(session)?;
    Ok(ExitCode::SUCCESS)
}

fn export(approver: &Approver, folder: &Path) -> Result<ExitCode, Failure> {
    let manifest = approver.export(folder)?;
    for log in &manifest.contents.logs {
        println!("{}: {} events", log.file, log.events);
    }
    println!("Wrote {}. Give the public keys to who checks it in another way.", folder.display());
    Ok(ExitCode::SUCCESS)
}

fn replay(
    log: &Path,
    recording: &Path,
    public_key: &Path,
    at: Option<u64>,
    compare: Option<&Path>,
) -> Result<ExitCode, Failure> {
    let mut replay = Replay::open(log, read_verifying_key(public_key)?, recording)?;
    if let Some(sequence) = at {
        println!("{}", serde_json::to_string_pretty(&replay.moment(sequence)?)?);
        return Ok(ExitCode::SUCCESS);
    }
    let report = match compare {
        Some(config) => replay.compare(Config::load(config)?.policy)?,
        None => replay.check()?,
    };
    for change in &report.changes {
        println!("{}", serde_json::to_string(change)?);
    }
    println!(
        "OK: {} events and {} decisions reproduced, {} from before the recording\nreplay {}",
        report.events, report.decisions, report.skipped, report.digest
    );
    Ok(ExitCode::SUCCESS)
}

fn approve(
    approver: &Approver,
    decision_id: &str,
    answer: Option<Resolution>,
) -> Result<ExitCode, Failure> {
    let record = approver.find(decision_id)?;
    eprintln!("{} {}", record.action.agent_id, record.action.target);
    for (name, argument) in &record.action.arguments {
        eprintln!("  {name} = {}", argument.value);
    }
    eprintln!("{}", explain(&record.decision));
    let Some(answer) = answer else {
        eprintln!("Not answered. Repeat with --yes to approve this exact action once, or --deny.");
        return Ok(ExitCode::FAILURE);
    };
    println!("{}", approver.resolve(decision_id, answer)?);
    Ok(ExitCode::SUCCESS)
}

fn dashboard(
    config: &Path,
    approver: Approver,
    valid_for: Duration,
    listen: SocketAddr,
) -> Result<ExitCode, Failure> {
    let listener = bind(listen)?;
    let (page, url) = Dashboard::new(&listener, &Config::load(config)?, approver, valid_for)?;
    println!("{url}");
    page.serve(&listener)?;
    Ok(ExitCode::SUCCESS)
}

fn serve_fleet(
    config: &Path,
    key: &Path,
    operator: &str,
    listen: SocketAddr,
) -> Result<ExitCode, Failure> {
    let listener = bind(listen)?;
    let (page, url) = Fleet::new(&listener, config, read_signing_key(key)?, operator)?;
    println!("{url}");
    page.serve(&listener)?;
    Ok(ExitCode::SUCCESS)
}

fn apply_for_fleet(
    config: &Path,
    approver: &Approver,
    valid_for: Duration,
) -> Result<ExitCode, Failure> {
    let mut request = String::new();
    io::stdin().lock().take(MAX_REQUEST_BYTES).read_line(&mut request)?;
    respond(&apply(&Config::load(config)?, approver, valid_for, &request)?)?;
    Ok(ExitCode::SUCCESS)
}

fn anchor_log(config: &Path) -> Result<ExitCode, Failure> {
    println!("OK: {} events anchored", anchor(&Config::load(config)?)?);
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
