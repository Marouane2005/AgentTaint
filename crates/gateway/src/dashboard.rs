//! Local web page for the person who watches the agent: live decisions, the
//! inbox of held actions, and where each argument came from.
//!
//! Runs as its own process. It only reads the gateway's log, and answers held
//! decisions through [`Approver`]; the private key never leaves this process.

use crate::wire::{self, Headers, Reply, allow_body, finish, read_request};
use crate::{Approver, Resolution, ResolveError, explain, system_clock};
use agent_os_audit_log::{LogReader, Record, VerifyError, is_fresh};
use agent_os_contracts::{DecisionRecord, EventKind, Verdict, sha256_hex};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{self, BufReader};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

const PAGE: &str = include_str!("../assets/dashboard.html");
const STYLE: &str = include_str!("../assets/dashboard.css");
const SCRIPT: &str = include_str!("../assets/dashboard.js");
const ICON: &str = include_str!("../assets/icon.svg");

const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; \
     frame-ancestors 'none'";
/// Events kept for display. The log itself keeps all of them.
const KEPT: usize = 5_000;
const PER_ANSWER: usize = 500;
const MAX_PENDING: usize = 200;
const MAX_BODY: u64 = 4 << 10;
/// How often everything is verified from the first event again. New events are
/// verified as they are read.
const FULL_CHECK: Duration = Duration::from_secs(30);

/// Access data for one run. Only `access` leaves the process, in the URL.
struct Secrets {
    access: String,
    cookie: String,
    csrf: String,
}

fn secret() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(hex::encode(bytes))
}

/// Compares digests, so the time it takes says nothing about the secret.
fn matches(given: Option<&str>, secret: &str) -> bool {
    given.is_some_and(|given| sha256_hex(given) == sha256_hex(secret))
}

/// What is known from the logs so far.
struct View {
    gateway: LogReader,
    approver: LogReader,
    /// Counts events of both logs in the order they were read.
    next: u64,
    events: VecDeque<Value>,
    /// The latest held decision per session and action.
    pending: BTreeMap<u64, Value>,
    waiting: HashMap<(String, String), u64>,
    answered: HashSet<String>,
    events_verified: u64,
    checked_at: u64,
    /// The first failure. Stays until the process is restarted: a log that
    /// verifies again after it did not was changed twice.
    broken: Option<String>,
}

impl View {
    fn record(&mut self, record: &Record, log: &str) {
        let event = &record.event;
        let mut payload: Value = serde_json::from_str(record.payload.get()).unwrap_or_default();
        let number = self.next;
        self.next += 1;
        let mut is_waiting = false;
        match event.kind {
            EventKind::Decision => {
                if let Ok(found) = serde_json::from_value::<DecisionRecord>(payload.clone()) {
                    if let Value::Object(payload) = &mut payload {
                        payload.insert("explanation".into(), explain(&found.decision).into());
                    }
                    let action = (event.session_id.clone(), found.decision.action_digest.clone());
                    // A repeated action is one question, asked by its latest decision.
                    if let Some(earlier) = self.waiting.remove(&action) {
                        self.pending.remove(&earlier);
                    }
                    let open = !self.answered.contains(&found.decision.decision_id);
                    if found.decision.verdict == Verdict::Confirm && open {
                        self.waiting.insert(action, number);
                        is_waiting = true;
                    }
                }
            }
            EventKind::ApprovalConsumed
            | EventKind::ApprovalGranted
            | EventKind::ApprovalDenied => {
                if let Some(id) = &event.decision_id {
                    self.answered.insert(id.clone());
                    self.pending.retain(|_, held| held["decision_id"] != id.as_str());
                }
            }
            EventKind::InputObserved
            | EventKind::CapabilityRevoked
            | EventKind::AgentSpawned
            | EventKind::CapabilityPresented
            | EventKind::SandboxRan
            | EventKind::SessionStopped
            | EventKind::LogRecovered => {}
        }
        let shown = json!({
            "n": number,
            "log": log,
            "sequence": event.sequence,
            "time": event.timestamp_ms,
            "session": event.session_id,
            "kind": event.kind,
            "decision_id": event.decision_id,
            "payload": payload,
        });
        if is_waiting {
            self.pending.insert(number, shown.clone());
        }
        self.events.push_back(shown);
        if self.events.len() > KEPT {
            self.events.pop_front();
        }
    }

    fn refresh(&mut self, approver: &Approver) {
        for (path, is_gateway) in [(approver.log(), true), (&approver.control_log(), false)] {
            let mut records = Vec::new();
            let reader = if is_gateway { &mut self.gateway } else { &mut self.approver };
            if is_fresh(path) && reader.is_unread() {
                continue;
            }
            match reader.read_new(|record| records.push(record.clone())) {
                Ok(report) if is_gateway => self.events_verified = report.events,
                Ok(_) => {}
                Err(error) => self.fail(&error),
            }
            // What was read before an error was still verified.
            let name = if is_gateway { "gateway" } else { "approver" };
            records.iter().for_each(|record| self.record(record, name));
        }
    }

    fn fail(&mut self, error: &VerifyError) {
        self.broken.get_or_insert_with(|| error.to_string());
    }

    fn state(&self, after: Option<u64>, csrf: &str) -> Value {
        let new = self.events.iter().filter(|e| after.is_none_or(|n| e["n"].as_u64() > Some(n)));
        let events: Vec<&Value> = new.take(PER_ANSWER).collect();
        let last = events.last().and_then(|e| e["n"].as_u64()).or(after);
        json!({
            "csrf": csrf,
            "more": last.map_or(0, |n| n + 1) < self.next,
            "events": events,
            "pending": self.pending.values().take(MAX_PENDING).collect::<Vec<_>>(),
            "pending_total": self.pending.len(),
            "now": system_clock(),
            "chain": {
                "broken": self.broken,
                "events": self.events_verified,
                "checked_at": self.checked_at,
            },
        })
    }
}

pub struct Dashboard {
    approver: Approver,
    /// How long an approval given here is good for.
    valid_for: Duration,
    view: Mutex<View>,
    secrets: Secrets,
    port: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    decision_id: String,
    /// What the person was looking at.
    action_digest: String,
    answer: Choice,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Choice {
    Approve,
    Deny,
}

fn json_reply(status: u16, value: &Value) -> Reply {
    Reply::new(status, "application/json", value.to_string())
}

fn failure(status: u16, text: impl std::fmt::Display) -> Reply {
    json_reply(status, &json!({ "error": text.to_string() }))
}

impl Dashboard {
    /// Prepares the page and returns it with the URL that opens it.
    pub fn new(
        listener: &TcpListener,
        approver: Approver,
        valid_for: Duration,
    ) -> io::Result<(Self, String)> {
        let address = listener.local_addr()?;
        let secrets = Secrets { access: secret()?, cookie: secret()?, csrf: secret()? };
        let url = format!("http://{address}/?token={}", secrets.access);
        let view = View {
            gateway: LogReader::new(approver.log(), approver.log_key()),
            approver: LogReader::new(&approver.control_log(), approver.public_key()),
            next: 0,
            events: VecDeque::new(),
            pending: BTreeMap::new(),
            waiting: HashMap::new(),
            answered: HashSet::new(),
            events_verified: 0,
            checked_at: 0,
            broken: None,
        };
        let port = address.port();
        Ok((Self { approver, valid_for, view: Mutex::new(view), secrets, port }, url))
    }

    /// Serves the page until the process ends.
    pub fn serve(self, listener: &TcpListener) -> io::Result<()> {
        let page = Arc::new(self);
        let checker = Arc::clone(&page);
        std::thread::Builder::new().spawn(move || {
            while checker.check_everything().is_ok() {
                std::thread::sleep(FULL_CHECK);
            }
        })?;
        wire::serve(listener, move |stream| {
            let _ = page.answer(&stream).send(&mut &stream);
            finish(&stream);
        })
    }

    fn view(&self) -> Result<MutexGuard<'_, View>, Reply> {
        self.view.lock().map_err(|_| failure(500, "the dashboard failed; restart it"))
    }

    /// Finds changes to events that were already shown.
    fn check_everything(&self) -> Result<(), Reply> {
        let logs = [
            (self.approver.log().to_owned(), self.approver.log_key()),
            (self.approver.control_log(), self.approver.public_key()),
        ];
        // Outside the lock: a long log takes a while.
        let results = logs.iter().filter(|(path, _)| !is_fresh(path));
        let results: Vec<_> =
            results.map(|(path, key)| LogReader::new(path, *key).read_new(|_| {})).collect();
        let mut view = self.view()?;
        results.iter().filter_map(|r| r.as_ref().err()).for_each(|error| view.fail(error));
        if !results.is_empty() {
            view.checked_at = system_clock();
        }
        Ok(())
    }

    fn answer(&self, stream: &TcpStream) -> Reply {
        let reply = self.route(stream).unwrap_or_else(|reply| reply);
        reply
            .with("content-security-policy", CONTENT_SECURITY_POLICY)
            .with("cache-control", "no-store")
            .with("referrer-policy", "no-referrer")
            .with("x-frame-options", "DENY")
            .with("cross-origin-opener-policy", "same-origin")
            .with("cross-origin-resource-policy", "same-origin")
    }

    fn route(&self, stream: &TcpStream) -> Result<Reply, Reply> {
        let mut request = read_request(BufReader::new(stream))?
            .ok_or_else(|| Reply::text(400, "no request was sent"))?;
        if !wire::is_local(&request.headers, self.port) {
            return Err(Reply::text(403, "requests must come from this machine"));
        }
        let (path, query) = request.target.split_once('?').unwrap_or((&request.target, ""));
        let parameter = |name: &str| {
            query.split('&').find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
        };
        if (request.method.as_str(), path) == ("GET", "/") && !query.is_empty() {
            if !matches(parameter("token"), &self.secrets.access) {
                return Err(self.signed_out());
            }
            let cookie = format!(
                "{}={}; Path=/; HttpOnly; SameSite=Strict",
                self.cookie_name(),
                self.secrets.cookie
            );
            // Takes the token out of the address bar.
            return Ok(Reply::text(303, "").with("location", "/").with("set-cookie", &cookie));
        }
        if !self.is_signed_in(&request.headers) {
            return Err(self.signed_out());
        }
        match (request.method.as_str(), path) {
            ("GET", "/") => Ok(Reply::new(200, "text/html; charset=utf-8", PAGE)),
            ("GET", "/dashboard.css") => Ok(Reply::new(200, "text/css; charset=utf-8", STYLE)),
            ("GET", "/dashboard.js") => {
                Ok(Reply::new(200, "text/javascript; charset=utf-8", SCRIPT))
            }
            ("GET", "/icon.svg") => Ok(Reply::new(200, "image/svg+xml", ICON)),
            ("GET", "/api/state") => {
                let after = parameter("after").and_then(|n| n.parse().ok());
                let mut view = self.view()?;
                view.refresh(&self.approver);
                Ok(json_reply(200, &view.state(after, &self.secrets.csrf)))
            }
            ("POST", "/api/answer") => {
                // Browsers name the origin of every such request.
                let origin = request.headers.get("origin").is_some();
                if !origin || !matches(request.headers.get("x-csrf-token"), &self.secrets.csrf) {
                    return Err(failure(403, "the request did not come from this page"));
                }
                allow_body(&request.headers, stream).map_err(wire::WireError::from)?;
                let body = request.body.read_all(MAX_BODY)?;
                let answer: Answer =
                    serde_json::from_slice(&body).map_err(|_| failure(400, "malformed answer"))?;
                self.resolve(&answer)
            }
            ("GET" | "POST", _) => Err(Reply::text(404, "not found")),
            _ => Err(Reply::text(405, "method not allowed")),
        }
    }

    fn resolve(&self, answer: &Answer) -> Result<Reply, Reply> {
        if self.view()?.broken.is_some() {
            return Err(failure(409, "the log is not intact, so nothing can be approved"));
        }
        let resolution = match answer.answer {
            Choice::Approve => Resolution::Approve(self.valid_for),
            Choice::Deny => Resolution::Deny,
        };
        let result = self.approver.find(&answer.decision_id).and_then(|found| {
            if found.decision.action_digest != answer.action_digest {
                return Err(ResolveError::NotHeld);
            }
            self.approver.resolve(&answer.decision_id, resolution)
        });
        match result {
            // The token itself stays here; the browser has no use for it.
            Ok(_) => Ok(json_reply(200, &json!({ "minutes": self.valid_for.as_secs() / 60 }))),
            Err(error @ ResolveError::NotHeld) => Err(failure(404, error)),
            Err(error @ ResolveError::AlreadyResolved) => Err(failure(409, error)),
            Err(error) => Err(failure(500, error)),
        }
    }

    /// Cookies are shared between ports, so the name says which one.
    fn cookie_name(&self) -> String {
        format!("agenttaint_{}", self.port)
    }

    fn is_signed_in(&self, headers: &Headers) -> bool {
        let name = self.cookie_name();
        let cookies = headers.get("cookie").unwrap_or_default().split(';');
        let ours = cookies.filter_map(|c| c.trim().split_once('=')).find(|(n, _)| *n == name);
        matches(ours.map(|(_, value)| value), &self.secrets.cookie)
    }

    fn signed_out(&self) -> Reply {
        Reply::text(401, "Open the address that `agenttaint-gateway dashboard` printed.")
    }
}
