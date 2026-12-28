//! Local web page for the people who watch the agents: live decisions, held
//! actions, where each argument came from, what every agent may do, the
//! policy, the sandbox and the replay of any decision.
//!
//! Runs as its own process. It only reads what the gateway writes, and acts
//! through [`Approver`], which records everything first; the private key never
//! leaves this process.

use crate::policies::PolicyFile;
use crate::replay::{Replay, ReplayError};
use crate::roles::{People, Person, Right, Role, RoleChange};
use crate::wire::{self, Headers, Reply, allow_body, finish, read_request};
use crate::{
    Approver, CapabilityConfig, Config, Memory, Resolution, ResolveError, explain, system_clock,
};
use agent_os_audit_log::{LogReader, Record, VerifyError, is_fresh};
use agent_os_contracts::{DecisionRecord, EventKind, Verdict, sha256_hex};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::error::Error;
use std::io::{self, BufReader};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::Duration;

const PAGE: &str = include_str!("../assets/dashboard.html");
const STYLE: &str = include_str!("../assets/dashboard.css");
const SCRIPT: &str = include_str!("../assets/dashboard.js");
const VIEWS: &str = include_str!("../assets/views.js");
const ICON: &str = include_str!("../assets/icon.svg");

const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; \
     frame-ancestors 'none'";
/// Name of the gateway's log, next to the approver's.
const GATEWAY: &str = "gateway";
/// Events kept for display. The log itself keeps all of them.
const KEPT: usize = 5_000;
const PER_ANSWER: usize = 500;
const MAX_PENDING: usize = 200;
const MAX_BODY: u64 = 4 << 10;
const MAX_POLICY: u64 = 256 << 10;
/// Agents and capabilities shown, those that acted last.
const MAX_AGENTS: usize = 200;
/// How often everything is verified from the first event again. New events are
/// verified as they are read.
const FULL_CHECK: Duration = Duration::from_secs(30);

/// Access data for one run. Only `access` leaves the process, in the URL. It
/// lets the operator in; everybody else has a token of their own.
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

/// A secret of its own for everybody, which ends with their token.
fn derived(secret: &str, token_sha256: &str) -> String {
    sha256_hex(format!("{secret}{token_sha256}"))
}

/// What one agent did in one session.
#[derive(Default)]
struct Deeds {
    allowed: u64,
    held: u64,
    blocked: u64,
    last: u64,
}

/// What is known from the logs so far.
struct View {
    /// What the gateway knows from its log: budgets, revocations, stops.
    memory: Memory,
    /// By session and agent.
    deeds: HashMap<(String, String), Deeds>,
    stopped: BTreeSet<String>,
    people: People,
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
        if log == GATEWAY {
            self.memory.restore(record);
        } else {
            self.people.restore(record);
        }
        let number = self.next;
        self.next += 1;
        let mut is_waiting = false;
        match event.kind {
            EventKind::Decision => {
                if let Ok(found) = serde_json::from_value::<DecisionRecord>(payload.clone()) {
                    if let Value::Object(payload) = &mut payload {
                        payload.insert("explanation".into(), explain(&found.decision).into());
                    }
                    let agent = (event.session_id.clone(), found.action.agent_id.clone());
                    let deeds = self.deeds.entry(agent).or_default();
                    deeds.last = event.timestamp_ms;
                    match found.decision.verdict {
                        Verdict::Allow => deeds.allowed += 1,
                        Verdict::Confirm => deeds.held += 1,
                        Verdict::Block => deeds.blocked += 1,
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
            EventKind::SessionStopped => {
                self.stopped.insert(event.session_id.clone());
            }
            EventKind::InputObserved
            | EventKind::CapabilityRevoked
            | EventKind::AgentSpawned
            | EventKind::CapabilityPresented
            | EventKind::SandboxRan
            | EventKind::RoleChanged
            | EventKind::ControlAction
            | EventKind::LogRecovered => {}
        }
        if let Value::Object(payload) = &mut payload {
            payload.remove("token_sha256");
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
            let name = if is_gateway { GATEWAY } else { "approver" };
            records.iter().for_each(|record| self.record(record, name));
        }
    }

    fn fail(&mut self, error: &VerifyError) {
        self.broken.get_or_insert_with(|| error.to_string());
    }

    fn state(&self, after: Option<u64>, person: &Person, csrf: &str) -> Value {
        let new = self.events.iter().filter(|e| after.is_none_or(|n| e["n"].as_u64() > Some(n)));
        let events: Vec<&Value> = new.take(PER_ANSWER).collect();
        let last = events.last().and_then(|e| e["n"].as_u64()).or(after);
        json!({
            "csrf": csrf,
            "me": {
                "name": person.approver.name(),
                "role": person.role,
                "may": if self.trusts(person) { person.role.rights() } else { &[] },
            },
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

impl View {
    /// Roles come from the approver's log. If something was changed there,
    /// only the operator, who has none from it, can still act.
    fn trusts(&self, person: &Person) -> bool {
        person.is_operator || self.broken.is_none()
    }

    /// Who acts, with what right, and how much of it is used up.
    fn agents(&self) -> Value {
        let mut agents: Vec<_> = self.deeds.iter().collect();
        agents.sort_by_key(|(who, deeds)| (std::cmp::Reverse(deeds.last), *who));
        agents.truncate(MAX_AGENTS);
        let agents: Vec<_> = agents
            .into_iter()
            .map(|((session, agent), deeds)| {
                json!({
                    "session": session, "agent": agent, "allowed": deeds.allowed,
                    "held": deeds.held, "blocked": deeds.blocked, "last": deeds.last,
                })
            })
            .collect();
        let mut granted: Vec<Value> = Vec::new();
        if let Some(rights) = &self.memory.rights {
            let mut all: Vec<_> = rights.introduced.values().collect();
            all.sort_by_key(|claims| std::cmp::Reverse(claims.expires_at_ms));
            granted.extend(all.into_iter().take(MAX_AGENTS).map(|claims| {
                let (calls, children) = rights.ledger.used(&claims.revocation_id);
                let revoked = rights.ledger.is_revoked(&claims.revocation_id);
                json!({ "claims": claims, "calls": calls, "children": children, "revoked": revoked })
            }));
        }
        json!({ "agents": agents, "capabilities": granted, "stopped": self.stopped })
    }
}

pub struct Dashboard {
    config: Config,
    policy: PolicyFile,
    /// Held during a replay, which takes a processor and much memory.
    replaying: Mutex<()>,
    saving: Mutex<()>,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stop {
    session: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    text: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Save {
    text: String,
    /// Digest of the text that was edited.
    replaces: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct At {
    sequence: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewRole {
    name: String,
    role: Option<Role>,
}

fn parse<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, Reply> {
    serde_json::from_slice(body).map_err(|_| failure(400, "malformed request"))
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
        config: &Config,
        approver: Approver,
        valid_for: Duration,
    ) -> Result<(Self, String), Box<dyn Error + Send + Sync>> {
        let address = listener.local_addr()?;
        let secrets = Secrets { access: secret()?, cookie: secret()?, csrf: secret()? };
        let url = format!("http://{address}/?token={}", secrets.access);
        let issuer = config.capabilities.as_ref().map(CapabilityConfig::issuer_key).transpose()?;
        // Starting agents takes the issuer's private key, which is not for here.
        let readable = Config { agents: None, ..config.clone() };
        let view = View {
            memory: Memory::new(&readable, approver.public_key(), issuer)?,
            deeds: HashMap::new(),
            stopped: BTreeSet::new(),
            people: People::default(),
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
        let page = Self {
            policy: PolicyFile::new(config)?,
            config: config.clone(),
            replaying: Mutex::new(()),
            saving: Mutex::new(()),
            approver,
            valid_for,
            view: Mutex::new(view),
            secrets,
            port,
        };
        Ok((page, url))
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

    fn fresh_view(&self) -> Result<MutexGuard<'_, View>, Reply> {
        let mut view = self.view()?;
        view.refresh(&self.approver);
        Ok(view)
    }

    /// The operator, who has the key and no token digest, and all with a role.
    fn everybody(&self) -> Result<Vec<(Person, String)>, Reply> {
        let view = self.fresh_view()?;
        let operator =
            Person { approver: self.approver.clone(), role: Role::Admin, is_operator: true };
        let others = view.people.iter().map(|(name, role, token)| {
            let approver = self.approver.named(name);
            (Person { approver, role, is_operator: false }, token.to_owned())
        });
        Ok(std::iter::once((operator, String::new())).chain(others).collect())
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
            let known = parameter("token").and_then(|token| {
                let is_operator = matches(Some(token), &self.secrets.access);
                self.everybody().ok()?.into_iter().find(|(person, digest)| {
                    if person.is_operator { is_operator } else { *digest == sha256_hex(token) }
                })
            });
            let (person, digest) = known.ok_or_else(|| self.signed_out())?;
            self.note(&person, "sign_in", &json!({}))?;
            let cookie = derived(&self.secrets.cookie, &digest);
            let cookie =
                format!("{}={cookie}; Path=/; HttpOnly; SameSite=Strict", self.cookie_name());
            // Takes the token out of the address bar.
            return Ok(Reply::text(303, "").with("location", "/").with("set-cookie", &cookie));
        }
        let (person, digest) =
            self.signed_in(&request.headers)?.ok_or_else(|| self.signed_out())?;
        let csrf = derived(&self.secrets.csrf, &digest);
        match (request.method.as_str(), path) {
            ("GET", "/") => Ok(Reply::new(200, "text/html; charset=utf-8", PAGE)),
            ("GET", "/dashboard.css") => Ok(Reply::new(200, "text/css; charset=utf-8", STYLE)),
            ("GET", "/dashboard.js") => {
                Ok(Reply::new(200, "text/javascript; charset=utf-8", SCRIPT))
            }
            ("GET", "/views.js") => Ok(Reply::new(200, "text/javascript; charset=utf-8", VIEWS)),
            ("GET", "/icon.svg") => Ok(Reply::new(200, "image/svg+xml", ICON)),
            ("GET", "/api/state") => {
                let after = parameter("after").and_then(|n| n.parse().ok());
                Ok(json_reply(200, &self.fresh_view()?.state(after, &person, &csrf)))
            }
            ("GET", "/api/agents") => Ok(json_reply(200, &self.fresh_view()?.agents())),
            ("GET", "/api/people") => self.show_people(),
            ("GET", "/api/policy") => self.show_policy(),
            ("GET", "/api/sandbox") => Ok(self.show_sandbox()),
            ("POST", path) if path.starts_with("/api/") => {
                // Browsers name the origin of every such request.
                let origin = request.headers.get("origin").is_some();
                if !origin || !matches(request.headers.get("x-csrf-token"), &csrf) {
                    return Err(failure(403, "the request did not come from this page"));
                }
                allow_body(&request.headers, stream).map_err(wire::WireError::from)?;
                let is_policy = path.starts_with("/api/policy/");
                let path = path.to_owned();
                let body = request.body.read_all(if is_policy { MAX_POLICY } else { MAX_BODY })?;
                self.act(&person, &path, &body)
            }
            ("GET" | "POST", _) => Err(Reply::text(404, "not found")),
            _ => Err(Reply::text(405, "method not allowed")),
        }
    }

    /// Refuses what the person's role does not allow, and records the attempt.
    fn demand(&self, person: &Person, right: Right) -> Result<(), Reply> {
        if !self.fresh_view()?.trusts(person) {
            return Err(failure(409, "the log is not intact, so nobody but the operator can act"));
        }
        if person.may(right) {
            return Ok(());
        }
        self.note(person, "refused", &json!({ "right": right }))?;
        Err(failure(403, "your role does not allow this"))
    }

    fn act(&self, person: &Person, path: &str, body: &[u8]) -> Result<Reply, Reply> {
        let right = match path {
            "/api/answer" => Right::Answer,
            "/api/stop" => Right::Stop,
            "/api/policy/check" | "/api/policy/simulate" => Right::Simulate,
            "/api/policy/save" => Right::EditPolicy,
            "/api/replay" | "/api/moment" => Right::Replay,
            "/api/people" => Right::ManagePeople,
            _ => return Err(Reply::text(404, "not found")),
        };
        self.demand(person, right)?;
        match path {
            "/api/answer" => self.resolve(person, &parse(body)?),
            "/api/people" => self.change_role(person, &parse(body)?),
            "/api/stop" => {
                let Stop { session } = parse(body)?;
                person.approver.stop(&session).map_err(|e| failure(500, e))?;
                Ok(json_reply(200, &json!({})))
            }
            "/api/policy/check" => {
                let Draft { text } = parse(body)?;
                Ok(json_reply(200, &self.findings(&text)))
            }
            "/api/policy/simulate" => {
                let Draft { text } = parse(body)?;
                let policy = self.policy.with(&text).map_err(|e| failure(422, e))?;
                self.note(person, "simulate_policy", &json!({ "sha256": sha256_hex(&text) }))?;
                let report = self.replay(|replay| replay.compare(policy))?;
                Ok(json_reply(200, &json!(report)))
            }
            "/api/policy/save" => self.save_policy(person, &parse(body)?),
            "/api/replay" => {
                self.note(person, "replay", &json!({}))?;
                Ok(json_reply(200, &json!(self.replay(Replay::check)?)))
            }
            // It shows what the log keeps to itself.
            "/api/moment" => {
                let At { sequence } = parse(body)?;
                self.note(person, "read_recording", &json!({ "sequence": sequence }))?;
                let moment = self.replay(|replay| replay.moment(sequence))?;
                Ok(json_reply(200, &json!(moment)))
            }
            _ => Err(Reply::text(404, "not found")),
        }
    }

    /// Nothing is done that could not be recorded.
    fn note(&self, person: &Person, action: &str, detail: &Value) -> Result<(), Reply> {
        let payload = json!({
            "person": person.approver.name(), "role": person.role,
            "action": action, "detail": detail,
        });
        let noted = person.approver.note(EventKind::ControlAction, &payload);
        noted.map_err(|e| failure(500, e))
    }

    fn show_people(&self) -> Result<Reply, Reply> {
        let people: Vec<_> = self.everybody()?;
        let people = people.iter().map(|(person, _)| {
            json!({
                "name": person.approver.name(), "role": person.role,
                "is_operator": person.is_operator,
            })
        });
        let roles = Role::ALL.map(|role| json!({ "role": role, "may": role.rights() }));
        let people: Vec<_> = people.collect();
        Ok(json_reply(200, &json!({ "people": people, "roles": roles })))
    }

    /// Every change ends what the person signed in with before.
    fn change_role(&self, person: &Person, new: &NewRole) -> Result<Reply, Reply> {
        let view = self.fresh_view()?;
        let is_known = view.people.iter().any(|(name, ..)| name == new.name);
        if !view.people.can_be_called(&new.name, self.approver.name()) {
            return Err(failure(
                422,
                "this name is taken, or has something else than letters, digits, - and _",
            ));
        }
        if new.role.is_none() && !is_known {
            return Err(failure(404, "nobody has this name"));
        }
        drop(view);
        let token = secret().map_err(|e| failure(500, e))?;
        let change = RoleChange {
            person: person.approver.name().to_owned(),
            name: new.name.clone(),
            role: new.role,
            token_sha256: sha256_hex(&token),
        };
        let noted = person.approver.note(EventKind::RoleChanged, &json!(change));
        noted.map_err(|e| failure(500, e))?;
        Ok(json_reply(200, &json!({ "token": new.role.map(|_| token) })))
    }

    fn replay<T>(
        &self,
        run: impl FnOnce(&mut Replay) -> Result<T, ReplayError>,
    ) -> Result<T, Reply> {
        let Some(recording) = &self.config.recording else {
            return Err(failure(409, "nothing is recorded; set `recording` in the configuration"));
        };
        let _one = match self.replaying.try_lock() {
            Err(TryLockError::WouldBlock) => {
                return Err(failure(503, "another replay is running; try again"));
            }
            // It holds nothing that a panic could have left half done.
            Err(TryLockError::Poisoned(lock)) => lock.into_inner(),
            Ok(lock) => lock,
        };
        Replay::open_running(self.approver.log(), self.approver.log_key(), recording)
            .and_then(|mut replay| run(&mut replay))
            .map_err(|e| failure(422, e))
    }

    fn findings(&self, text: &str) -> Value {
        let is_valid = self.policy.with(text).is_ok();
        json!({ "valid": is_valid, "findings": self.policy.findings(text) })
    }

    fn show_policy(&self) -> Result<Reply, Reply> {
        let text = self.policy.read().map_err(|e| failure(500, e))?;
        Ok(json_reply(
            200,
            &json!({
                "file": self.policy.path(),
                "can_save": self.policy.can_save(),
                "preset": self.config.policy.preset,
                "sha256": sha256_hex(&text),
                "check": self.findings(&text),
                "text": text,
            }),
        ))
    }

    fn save_policy(&self, person: &Person, save: &Save) -> Result<Reply, Reply> {
        let _one = self.saving.lock().map_err(|_| failure(500, "saving failed before"))?;
        self.policy.with(&save.text).map_err(|e| failure(422, e))?;
        let failed = |e: io::Error| failure(500, e);
        if !self.policy.is_current(&save.replaces).map_err(failed)? {
            return Err(failure(409, "the file was changed by someone else; load it again"));
        }
        let sha256 = sha256_hex(&save.text);
        let detail =
            json!({ "file": self.policy.path(), "sha256": sha256, "replaces": save.replaces });
        self.note(person, "save_policy", &detail)?;
        self.policy.save(&save.text).map_err(failed)?;
        Ok(json_reply(200, &json!({ "sha256": sha256 })))
    }

    /// What commands in the workspace are held to, and whether this host can.
    fn show_sandbox(&self) -> Reply {
        let Some(workspace) = &self.config.workspace else { return json_reply(200, &json!({})) };
        let spec = workspace.spec("", "", "true", &workspace.root);
        let ask = |program: &Path, verb: &str| -> Result<String, String> {
            let folder = tempfile::tempdir().map_err(|e| e.to_string())?;
            let file = folder.path().join("spec.json");
            let text = serde_json::to_string(&spec).map_err(|e| e.to_string())?;
            std::fs::write(&file, text).map_err(|e| e.to_string())?;
            let mut asked = Command::new(program);
            asked.args([verb, "--spec"]).arg(&file).stdin(Stdio::null());
            let done = asked.output().map_err(|e| format!("{}: {e}", program.display()))?;
            match done.status.success() {
                true => Ok(String::from_utf8_lossy(&done.stdout).into_owned()),
                false => Err(String::from_utf8_lossy(&done.stderr).trim().to_owned()),
            }
        };
        let gateway = std::env::current_exe().unwrap_or_default();
        let sandbox = self.config.sandbox(&gateway);
        // Every tier puts this one inside its own.
        let rules = ask(&gateway.with_file_name("agenttaint-sandbox"), "rules");
        let rules: Value =
            rules.ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default();
        json_reply(
            200,
            &json!({
                "sandbox": sandbox,
                "refused": ask(&sandbox, "check").err(),
                "limits": spec.limits,
                "environment": spec.environment.iter().map(|(name, _)| name).collect::<Vec<_>>(),
                "rules": rules,
            }),
        )
    }

    fn resolve(&self, person: &Person, answer: &Answer) -> Result<Reply, Reply> {
        if self.view()?.broken.is_some() {
            return Err(failure(409, "the log is not intact, so nothing can be approved"));
        }
        let resolution = match answer.answer {
            Choice::Approve => Resolution::Approve(self.valid_for),
            Choice::Deny => Resolution::Deny,
        };
        let result = person.approver.find(&answer.decision_id).and_then(|found| {
            if found.decision.action_digest != answer.action_digest {
                return Err(ResolveError::NotHeld);
            }
            person.approver.resolve(&answer.decision_id, resolution)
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

    /// Whoever the cookie belongs to, as long as they have the role they
    /// signed in with.
    fn signed_in(&self, headers: &Headers) -> Result<Option<(Person, String)>, Reply> {
        let name = self.cookie_name();
        let cookies = headers.get("cookie").unwrap_or_default().split(';');
        let ours = cookies.filter_map(|c| c.trim().split_once('=')).find(|(n, _)| *n == name);
        let given = ours.map(|(_, value)| value);
        let mut everybody = self.everybody()?.into_iter();
        Ok(everybody.find(|(_, digest)| matches(given, &derived(&self.secrets.cookie, digest))))
    }

    fn signed_out(&self) -> Reply {
        Reply::text(401, "Open the address that `agenttaint-gateway dashboard` printed.")
    }
}
