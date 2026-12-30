//! Sends the one request that compensates a call.
//!
//! An operator starts it. The policy decides about it like about any call, its
//! intent is on disk before it is sent, and it is sent once: an answer that
//! nobody saw leaves the compensation in doubt.

use crate::interceptors::Action;
use crate::mcp_http::{MAX_MESSAGE, Upstream, messages};
use crate::{Chain, Config, Gateway, McpFirewall, Outcome, explain};
use agent_os_contracts::OperationKind;
use agent_os_rewind::{self as rewind, Event, Prepared, Source, prepare_run, sha256};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};
use url::Url;

/// Revisions in which the messages used here mean the same.
const REVISIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const HANDSHAKE: Duration = Duration::from_secs(30);
const MAX_PAGES: usize = 50;

/// Where the compensating tool is.
pub enum Server {
    /// The command line of a server that speaks MCP on stdio.
    Command(Vec<String>),
    /// An MCP endpoint, and what to send as `Authorization`.
    Url(Url, Option<String>),
}

pub struct Run<'a> {
    pub compensation_id: &'a str,
    pub source: &'a Source,
    /// The result in the source is only the operator's word.
    pub attest: bool,
    pub capability: Option<Chain>,
    /// How long to wait for the answer.
    pub timeout: Duration,
}

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    /// The request was not sent, and the plan can still be run.
    #[error("nothing was sent: {0}")]
    Refused(String),
    /// It may have been sent.
    #[error("the outcome is unknown and in doubt: {0}")]
    Lost(String),
}

fn refused(error: impl std::fmt::Display) -> RunError {
    RunError::Refused(error.to_string())
}

/// Runs a planned compensation.
pub fn run(config: &Config, run: Run, server: Server) -> Result<rewind::Outcome, RunError> {
    let gateway = Gateway::open(config).map_err(refused)?;
    let off = || RunError::Refused("the journal is not on".into());
    let prepared = {
        let (ledger, contract) = gateway.ledger().zip(gateway.contract()).ok_or_else(off)?;
        prepare_run(ledger, contract, run.compensation_id, run.source, run.attest)
            .map_err(refused)?
    };
    let call = gateway.ledger().and_then(|ledger| ledger.call(&prepared.plan.call_id).ok());
    let call_session = call.map(|call| call.session.clone()).unwrap_or_default();

    let mut client = Client::start(server).map_err(refused)?;
    client.handshake(&prepared.plan.tool).map_err(RunError::Refused)?;

    // The same session every time, so that an approval of the held request
    // counts when the run is repeated.
    let session = format!("rewind-{}", run.compensation_id);
    let mut firewall = McpFirewall::new(gateway, config, &session);
    let Value::Object(arguments) = prepared.arguments.clone() else { return Err(off()) };
    let permit = match firewall.decide_action(
        Action {
            operation: OperationKind::McpTool,
            target: prepared.plan.tool.clone(),
            arguments,
            kinds: [].into(),
        },
        run.capability.clone(),
    ) {
        Outcome::Released(permit) => permit,
        refusal => return Err(RunError::Refused(explain(refusal.decision()))),
    };
    let request = permit.request();
    let arguments: Map<_, _> =
        request.arguments.iter().map(|(name, a)| (name.clone(), a.value.clone())).collect();
    let params = json!({ "name": request.target, "arguments": arguments });

    let compensation_id = run.compensation_id.to_owned();
    let gateway = firewall.gateway();
    let event = Event::CompensationIntentRecorded {
        compensation_id: compensation_id.clone(),
        request_sha256: sha256(&params),
    };
    let decision = Some(permit.decision().decision_id.as_str());
    gateway.journal(&call_session, decision, event).map_err(refused)?;
    let answer = send(gateway, &mut client, &call_session, &run, &prepared, params);
    if answer.is_err() {
        let event = Event::CompensationTransportLost { compensation_id };
        if let Err(error) = gateway.journal(&call_session, None, event) {
            // The next start puts it into doubt.
            eprintln!("agenttaint-gateway: {error}");
        }
    }
    answer.map_err(RunError::Lost)
}

fn send(
    gateway: &mut Gateway,
    client: &mut Client,
    session: &str,
    run: &Run,
    prepared: &Prepared,
    params: Value,
) -> Result<rewind::Outcome, String> {
    let compensation_id = run.compensation_id.to_owned();
    let event = Event::CompensationForwarded { compensation_id: compensation_id.clone() };
    gateway.journal(session, None, event).map_err(|e| format!("nothing was sent: {e}"))?;
    let answer = client.request("tools/call", params, run.timeout)?;
    let contract = gateway.contract().ok_or("the journal is not on")?;
    let outcome = rewind::classify(contract, prepared, &answer).map_err(|e| e.to_string())?;
    let payload = answer.get("result").or(answer.get("error")).unwrap_or(&Value::Null);
    let event = Event::CompensationResponseObserved {
        compensation_id,
        payload_sha256: sha256(payload),
        outcome: outcome.clone(),
    };
    gateway.journal(session, None, event).map_err(|e| e.to_string())?;
    Ok(outcome)
}

/// As much of an MCP client as one call takes.
struct Client {
    transport: Transport,
    /// Requests sent so far.
    count: u64,
}

enum Transport {
    Stdio { child: Child, input: ChildStdin, lines: Receiver<String> },
    Http { upstream: Arc<Upstream>, headers: Vec<(String, String)> },
}

impl Client {
    fn start(server: Server) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let transport = match server {
            Server::Url(url, authorization) => Transport::Http {
                upstream: Arc::new(Upstream::new(url)?),
                headers: authorization
                    .map(|value| ("authorization".into(), value))
                    .into_iter()
                    .collect(),
            },
            Server::Command(command) => {
                let (program, arguments) = command.split_first().ok_or("no server was given")?;
                let mut child = Command::new(program)
                    .args(arguments)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .map_err(|e| format!("cannot start {program}: {e}"))?;
                let input = child.stdin.take().ok_or("the server has no stdin")?;
                let mut output =
                    BufReader::new(child.stdout.take().ok_or("the server has no stdout")?);
                let (sender, lines) = channel();
                std::thread::spawn(move || {
                    loop {
                        let mut line = String::new();
                        let read = output.by_ref().take(MAX_MESSAGE).read_line(&mut line);
                        let whole = matches!(read, Ok(1..)) && line.ends_with('\n');
                        if !whole || sender.send(line).is_err() {
                            break;
                        }
                    }
                });
                Transport::Stdio { child, input, lines }
            }
        };
        Ok(Self { transport, count: 0 })
    }

    fn handshake(&mut self, tool: &str) -> Result<(), String> {
        let params = json!({
            "protocolVersion": REVISIONS.first(),
            "capabilities": {},
            "clientInfo": { "name": "agenttaint-gateway", "version": env!("CARGO_PKG_VERSION") },
        });
        let answer = self.request("initialize", params, HANDSHAKE)?;
        let revision = answer.pointer("/result/protocolVersion").and_then(Value::as_str);
        let revision = revision
            .filter(|revision| REVISIONS.contains(revision))
            .ok_or("the server did not agree on a revision of MCP")?;
        if let Transport::Http { headers, .. } = &mut self.transport {
            headers.push(("mcp-protocol-version".into(), revision.into()));
        }
        self.notify("notifications/initialized")?;
        let mut names = BTreeSet::new();
        let mut params = json!({});
        for _ in 0..MAX_PAGES {
            let answer = self.request("tools/list", params, HANDSHAKE)?;
            let tools = answer.pointer("/result/tools").and_then(Value::as_array);
            for found in tools.ok_or("the server's list of tools is malformed")? {
                let name = found.get("name").and_then(Value::as_str);
                if !names.insert(name.ok_or("the server lists a tool without a name")?.to_owned()) {
                    return Err("the server lists a tool twice".into());
                }
            }
            match answer.pointer("/result/nextCursor") {
                Some(Value::String(cursor)) => params = json!({ "cursor": cursor }),
                _ if names.contains(tool) => return Ok(()),
                _ => return Err(format!("the server does not offer the tool {tool:?}")),
            }
        }
        Err("the server's list of tools does not end".into())
    }

    fn notify(&mut self, method: &str) -> Result<(), String> {
        let message = json!({ "jsonrpc": "2.0", "method": method });
        match &mut self.transport {
            Transport::Stdio { input, .. } => write(input, &message),
            Transport::Http { upstream, headers } => {
                exchange(upstream, headers, &message, None, HANDSHAKE).map(|_| ())
            }
        }
    }

    /// Sends one request once and waits for its answer.
    fn request(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value, String> {
        self.count += 1;
        let id = Value::from(format!("rewind-{}", self.count));
        let message = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        match &mut self.transport {
            Transport::Stdio { input, lines, .. } => {
                write(input, &message)?;
                let deadline = Instant::now() + timeout;
                loop {
                    let left = deadline.saturating_duration_since(Instant::now());
                    let line = lines.recv_timeout(left).map_err(|_| "the server did not answer")?;
                    let received: Value = serde_json::from_str(&line)
                        .map_err(|_| "the server sent something that is not JSON")?;
                    if is_answer(&received, &id) {
                        return Ok(received);
                    }
                    if received.get("method") == Some(&json!("ping")) {
                        let id = received.get("id");
                        write(input, &json!({ "jsonrpc": "2.0", "id": id, "result": {} }))?;
                    }
                }
            }
            Transport::Http { upstream, headers } => {
                let (session, answer) = exchange(upstream, headers, &message, Some(id), timeout)?;
                if let Some(session) = session.filter(|_| method == "initialize") {
                    headers.push(("mcp-session-id".into(), session));
                }
                answer.ok_or_else(|| "the server did not answer".into())
            }
        }
    }
}

impl Drop for Client {
    /// The server has nothing left to do, and must not outlive the command.
    fn drop(&mut self) {
        if let Transport::Stdio { child, .. } = &mut self.transport {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn is_answer(message: &Value, id: &Value) -> bool {
    message.get("id") == Some(id)
        && message.get("method").is_none()
        && message.get("result").is_some() != message.get("error").is_some()
}

fn write(input: &mut ChildStdin, message: &Value) -> Result<(), String> {
    let written = writeln!(input, "{message}").and_then(|()| input.flush());
    written.map_err(|error| format!("the server cannot be written to: {error}"))
}

/// The session the server named, and its answer.
type Exchanged = (Option<String>, Option<Value>);

/// Posts one message. Its own thread makes the time limit cover all of it.
fn exchange(
    upstream: &Arc<Upstream>,
    headers: &[(String, String)],
    message: &Value,
    id: Option<Value>,
    timeout: Duration,
) -> Result<Exchanged, String> {
    let (upstream, headers, body) = (Arc::clone(upstream), headers.to_vec(), message.to_string());
    let (sender, receiver) = channel();
    std::thread::spawn(move || {
        let _ = sender.send(post(&upstream, &headers, &body, id.as_ref()));
    });
    let answer = receiver.recv_timeout(timeout).map_err(|_| "the server did not answer in time")?;
    answer.map_err(|error| format!("the server failed: {error}"))
}

fn post(
    upstream: &Upstream,
    headers: &[(String, String)],
    body: &str,
    id: Option<&Value>,
) -> io::Result<Exchanged> {
    let own =
        [("accept", "application/json, text/event-stream"), ("content-type", "application/json")];
    let headers: Vec<_> =
        own.into_iter().chain(headers.iter().map(|(n, v)| (n.as_str(), v.as_str()))).collect();
    let mut answer = upstream
        .send(upstream.connect()?, "POST", &headers, Some(body.as_bytes()))
        .map_err(io::Error::other)?;
    if !(200..300).contains(&answer.status) {
        return Err(io::Error::other(format!("it answered {}", answer.status)));
    }
    let session = answer.headers.get("mcp-session-id").map(str::to_owned);
    let Some(id) = id else { return Ok((session, None)) };
    let is_stream = answer.headers.get("content-type").unwrap_or_default().contains("event-stream");
    if !is_stream {
        let bytes = answer.body.read_all(MAX_MESSAGE).map_err(io::Error::other)?;
        let message = serde_json::from_slice(&bytes)?;
        return Ok((session, is_answer(&message, id).then_some(message)));
    }
    let answer = messages(answer.body)
        .filter_map(|data| serde_json::from_str(&data).ok())
        .find(|message| is_answer(message, id));
    Ok((session, answer))
}
