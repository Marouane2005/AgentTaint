//! Local web page for the people who watch the agents: live decisions, held
//! actions, where each argument came from, what every agent may do, the
//! policy, the sandbox and the replay of any decision.
//!
//! Runs as its own process. It only reads what the gateway writes, and acts
//! through [`Approver`], which records everything first; the private key never
//! leaves this process.

use crate::oidc::{Flow, Provider, Reason};
use crate::policies::PolicyFile;
use crate::replay::{Replay, ReplayError};
use crate::roles::{Member, PROVIDER, People, Person, Right, Role, RoleChange};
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
use url::form_urlencoded;

const PAGE: &str = include_str!("../assets/dashboard.html");
const STYLE: &str = include_str!("../assets/dashboard.css");
const SCRIPT: &str = include_str!("../assets/dashboard.js");
const VIEWS: &str = include_str!("../assets/views.js");
const ICON: &str = include_str!("../assets/icon.svg");
const SIGN_IN: &str = include_str!("../assets/sign-in.html");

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
/// Attempts to sign in at the provider that are under way.
const MAX_FLOWS: usize = 256;
/// Failures recorded per minute that did not begin here. Any web page can send
/// a browser here to cause them; all of them are refused.
const MAX_STRAYS: u32 = 10;

/// A browser that is signed in.
struct Session {
    /// Token digest of the person when they signed in. Another one, or none,
    /// means that their role was changed since, which ends the session.
    token_sha256: String,
    csrf: String,
    until: u64,
}

/// Who is signed in, and who is about to be.
#[derive(Default)]
struct Entrance {
    /// By the digest of the cookie, so that looking one up says nothing about
    /// the others.
    sessions: HashMap<String, Session>,
    /// By their `state`.
    flows: HashMap<String, Flow>,
    /// The minute of the last stray failure, and how many it had.
    strays: (u64, u32),
}

impl Entrance {
    fn session(&self, cookie: &str, now: u64) -> Option<&Session> {
        self.sessions.get(&sha256_hex(cookie)).filter(|session| now < session.until)
    }

    fn remember(&mut self, flow: Flow, now: u64) {
        self.flows.retain(|_, flow| now < flow.until);
        if self.flows.len() >= MAX_FLOWS {
            let oldest = self.flows.values().min_by_key(|f| f.until).map(|f| f.state.clone());
            oldest.map(|state| self.flows.remove(&state));
        }
        self.flows.insert(flow.state.clone(), flow);
    }

    /// Every attempt ends the first time the browser comes back from it.
    fn take(&mut self, state: &str, now: u64) -> Result<Flow, Reason> {
        self.flows.remove(state).filter(|flow| now < flow.until).ok_or("sign-in-expired")
    }

    fn is_worth_a_record(&mut self, now: u64) -> bool {
        let minute = now / 60_000;
        if self.strays.0 != minute {
            self.strays = (minute, 0);
        }
        self.strays.1 = self.strays.1.saturating_add(1);
        self.strays.1 <= MAX_STRAYS
    }
}

pub(crate) fn secret() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(hex::encode(bytes))
}

/// Compares digests, so the time it takes says nothing about the secret.
fn matches(given: Option<&str>, secret: &str) -> bool {
    given.is_some_and(|given| sha256_hex(given) == sha256_hex(secret))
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
            payload.remove("account_sha256");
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
    /// In the address that lets the operator in.
    access: String,
    provider: Option<Provider>,
    entrance: Mutex<Entrance>,
    /// Held from looking at somebody's role until the new one is recorded.
    changing_roles: Mutex<()>,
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

/// `message` is part of the program, so it cannot bring markup.
fn sign_in_page(status: u16, message: &'static str) -> Reply {
    Reply::new(status, "text/html; charset=utf-8", SIGN_IN.replace("{message}", message))
}

fn parse<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, Reply> {
    serde_json::from_slice(body).map_err(|_| failure(400, "malformed request"))
}

fn style() -> Reply {
    Reply::new(200, "text/css; charset=utf-8", STYLE)
}

fn icon() -> Reply {
    Reply::new(200, "image/svg+xml", ICON)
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
        let access = secret()?;
        let provider = config.sign_in.as_ref().map(Provider::new).transpose()?;
        let url = match provider.as_ref().is_none_or(|p| p.config.links) {
            true => format!("http://{address}/?token={access}"),
            false => format!("http://{address}/"),
        };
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
            access,
            provider,
            entrance: Mutex::default(),
            changing_roles: Mutex::new(()),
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

    fn entrance(&self) -> Result<MutexGuard<'_, Entrance>, Reply> {
        self.entrance.lock().map_err(|_| failure(500, "the dashboard failed; restart it"))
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
        let others = view.people.iter().map(|(name, member)| {
            let approver = self.approver.named(name);
            let person = Person { approver, role: member.role, is_operator: false };
            (person, member.token_sha256.clone())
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
        match (request.method.as_str(), path, &self.provider) {
            ("GET", "/", _) if !query.is_empty() => {
                let token = parameter("token").filter(|_| self.has_links());
                return self.follow_link(token.ok_or_else(|| self.signed_out())?);
            }
            ("GET", "/sso/start", Some(provider)) => {
                return self.start_sign_in(provider, &request.headers);
            }
            ("GET", "/sso/callback", Some(provider)) => {
                return self.finish_sign_in(provider, &request.headers, query);
            }
            // The page to sign in on needs them.
            ("GET", "/dashboard.css", Some(_)) => return Ok(style()),
            ("GET", "/icon.svg", Some(_)) => return Ok(icon()),
            _ => {}
        }
        let (person, cookie, csrf) =
            self.signed_in(&request.headers)?.ok_or_else(|| self.signed_out())?;
        match (request.method.as_str(), path) {
            ("GET", "/") => Ok(Reply::new(200, "text/html; charset=utf-8", PAGE)),
            ("GET", "/dashboard.css") => Ok(style()),
            ("GET", "/dashboard.js") => {
                Ok(Reply::new(200, "text/javascript; charset=utf-8", SCRIPT))
            }
            ("GET", "/views.js") => Ok(Reply::new(200, "text/javascript; charset=utf-8", VIEWS)),
            ("GET", "/icon.svg") => Ok(icon()),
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
                if path == "/api/sign-out" {
                    return self.sign_out(&person, &cookie);
                }
                self.act(&person, &path, &body)
            }
            ("GET" | "POST", _) => Err(Reply::text(404, "not found")),
            _ => Err(Reply::text(405, "method not allowed")),
        }
    }

    fn has_links(&self) -> bool {
        self.provider.as_ref().is_none_or(|provider| provider.config.links)
    }

    fn follow_link(&self, token: &str) -> Result<Reply, Reply> {
        let is_operator = matches(Some(token), &self.access);
        let mut everybody = self.everybody()?.into_iter();
        let known = everybody.find(|(person, digest)| {
            if person.is_operator { is_operator } else { *digest == sha256_hex(token) }
        });
        let (person, digest) = known.ok_or_else(|| self.signed_out())?;
        self.note(&person, "sign_in", &json!({}))?;
        // As good as the link itself, which can be opened again at any time.
        let cookie = self.open_session(digest, u64::MAX)?;
        // Takes the token out of the address bar.
        Ok(Reply::text(303, "").with("location", "/").with("set-cookie", &cookie))
    }

    /// Lets a browser in and returns the cookie for it. It has no `Secure`,
    /// because the page is served without TLS and only on this machine.
    fn open_session(&self, token_sha256: String, until: u64) -> Result<String, Reply> {
        let random = || secret().map_err(|e| failure(500, e));
        let (value, csrf) = (random()?, random()?);
        let mut entrance = self.entrance()?;
        let now = system_clock();
        entrance.sessions.retain(|_, session| now < session.until);
        entrance.sessions.insert(sha256_hex(&value), Session { token_sha256, csrf, until });
        Ok(format!("{}={value}; Path=/; HttpOnly; SameSite=Strict", self.cookie_name()))
    }

    /// Ends this session. The one at the provider goes on, and so does a link.
    fn sign_out(&self, person: &Person, cookie: &str) -> Result<Reply, Reply> {
        // First of all, so that it ends even if that cannot be recorded.
        self.entrance()?.sessions.remove(&sha256_hex(cookie));
        self.note(person, "sign_out", &json!({}))?;
        let cookie =
            format!("{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0", self.cookie_name());
        Ok(json_reply(200, &json!({})).with("set-cookie", &cookie))
    }

    fn start_sign_in(&self, provider: &Provider, headers: &Headers) -> Result<Reply, Reply> {
        // One of the names of this machine, as was checked before.
        let host = headers.get("host").unwrap_or_default();
        let now = system_clock();
        let begun = provider.begin(format!("http://{host}/sso/callback"), now);
        let (to, flow) = match begun {
            Ok(begun) => begun,
            Err(reason) => return Err(self.stray(reason)?),
        };
        // `Lax`, because the provider's page is what leads back here.
        let cookie = format!(
            "{}={}; Path=/sso; HttpOnly; SameSite=Lax; Max-Age=600",
            self.flow_cookie(),
            flow.state
        );
        self.entrance()?.remember(flow, now);
        Ok(Reply::text(303, "").with("location", to.as_str()).with("set-cookie", &cookie))
    }

    /// The browser is back from the provider.
    fn finish_sign_in(
        &self,
        provider: &Provider,
        headers: &Headers,
        query: &str,
    ) -> Result<Reply, Reply> {
        let given: HashMap<String, String> =
            form_urlencoded::parse(query.as_bytes()).into_owned().collect();
        let text = |name: &str| given.get(name).map(String::as_str);
        let now = system_clock();
        // Only the browser that began it has the cookie. Otherwise a page could
        // sign somebody in as somebody else.
        let state = text("state").filter(|s| matches(cookie(headers, &self.flow_cookie()), s));
        let flow = state.ok_or("state-mismatch");
        let flow = match flow {
            Ok(state) => self.entrance()?.take(state, now),
            Err(reason) => Err(reason),
        };
        let flow = match flow {
            Ok(flow) => flow,
            Err(reason) => return Err(self.stray(reason)?),
        };
        let account = match (text("code"), text("iss")) {
            (_, Some(issuer)) if issuer != provider.config.issuer => Err("issuer-wrong"),
            (Some(code), _) if text("error").is_none() => provider.finish(&flow, code, now),
            _ => Err("provider-refused"),
        };
        let account = match account {
            Ok(account) => account,
            Err(reason) => return Err(self.refuse(None, &json!({ "reason": reason }))?),
        };

        let _one = self.changing_roles.lock().map_err(|_| failure(500, "a change failed"))?;
        let view = self.fresh_view()?;
        let is_same =
            |(_, m): &(&String, &Member)| m.account_sha256.as_ref() == Some(&account.sha256);
        // Somebody who is known keeps their name, whatever they call themselves now.
        let known = view.people.iter().find(is_same).map(|(n, member)| (n.clone(), member.clone()));
        let name = known.as_ref().map_or(&account.name, |(name, _)| name).clone();
        let is_free = known.is_some() || view.people.get(&name).is_none();
        let is_free = is_free && view.people.can_be_called(&name, self.approver.name());
        drop(view);
        let detail = |outcome: &str, value: Value| {
            json!({
                "issuer": provider.config.issuer, "subject": account.subject,
                "groups": account.groups, outcome: value,
            })
        };
        if !is_free {
            return Err(self.refuse(Some(&name), &detail("reason", "name-taken".into()))?);
        }
        let before = known.map(|(_, member)| member);
        let digest = match &before {
            Some(member) if Some(member.role) == account.role => member.token_sha256.clone(),
            None if account.role.is_none() => String::new(),
            _ => {
                let digest = sha256_hex(secret().map_err(|e| failure(500, e))?);
                self.record_role(&RoleChange {
                    person: PROVIDER.to_owned(),
                    name: name.clone(),
                    role: account.role,
                    token_sha256: digest.clone(),
                    account_sha256: Some(account.sha256),
                })?;
                digest
            }
        };
        let Some(role) = account.role else {
            return Err(self.refuse(Some(&name), &detail("reason", "no-role".into()))?);
        };
        let minutes = provider.config.session_minutes.get();
        let person = Person { approver: self.approver.named(&name), role, is_operator: false };
        self.note(&person, "sign_in", &detail("minutes", minutes.into()))?;
        let cookie = self.open_session(digest, now.saturating_add(u64::from(minutes) * 60_000))?;
        // A redirect would still count as coming from the provider's site, and
        // the browser would leave out the strict cookie.
        Ok(Reply::text(200, "Signed in.")
            .with("refresh", "0; url=/")
            .with("set-cookie", &cookie)
            .with("set-cookie", &self.no_flow()))
    }

    /// An answer to somebody who did not get in, once that is on record.
    fn refuse(&self, name: Option<&str>, detail: &Value) -> Result<Reply, Reply> {
        self.note_as(name, None, "sign_in_failed", detail)?;
        let reply = match detail["reason"].as_str() {
            Some("no-role") => {
                sign_in_page(403, "Your account is in no group that has a role here.")
            }
            Some("provider-unreachable") => {
                sign_in_page(502, "The identity provider cannot be reached.")
            }
            _ => sign_in_page(401, "You were not signed in. The log has the reason."),
        };
        Ok(reply.with("set-cookie", &self.no_flow()))
    }

    /// The same for a failure that anybody can cause.
    fn stray(&self, reason: Reason) -> Result<Reply, Reply> {
        if self.entrance()?.is_worth_a_record(system_clock()) {
            return self.refuse(None, &json!({ "reason": reason }));
        }
        Ok(sign_in_page(503, "Too many attempts failed. Try again in a minute."))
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
        self.note_as(Some(person.approver.name()), Some(person.role), action, detail)
    }

    fn note_as(
        &self,
        name: Option<&str>,
        role: Option<Role>,
        action: &str,
        detail: &Value,
    ) -> Result<(), Reply> {
        let payload = json!({ "person": name, "role": role, "action": action, "detail": detail });
        let noted = self.approver.note(EventKind::ControlAction, &payload);
        noted.map_err(|e| failure(500, e))
    }

    fn record_role(&self, change: &RoleChange) -> Result<(), Reply> {
        let noted = self.approver.note(EventKind::RoleChanged, &json!(change));
        noted.map_err(|e| failure(500, e))
    }

    fn show_people(&self) -> Result<Reply, Reply> {
        let shown = |name: &str, role: Role, is_operator: bool, has_account: bool| {
            json!({
                "name": name, "role": role, "is_operator": is_operator, "has_account": has_account,
            })
        };
        let view = self.fresh_view()?;
        let others = view
            .people
            .iter()
            .map(|(name, member)| shown(name, member.role, false, member.account_sha256.is_some()));
        let operator = shown(self.approver.name(), Role::Admin, true, false);
        let people: Vec<_> = std::iter::once(operator).chain(others).collect();
        let roles = Role::ALL.map(|role| json!({ "role": role, "may": role.rights() }));
        let links = self.has_links();
        Ok(json_reply(200, &json!({ "people": people, "roles": roles, "links": links })))
    }

    /// Every change ends what the person signed in with before.
    fn change_role(&self, person: &Person, new: &NewRole) -> Result<Reply, Reply> {
        let _one = self.changing_roles.lock().map_err(|_| failure(500, "a change failed"))?;
        let view = self.fresh_view()?;
        let known = view.people.get(&new.name);
        let (is_known, has_account) =
            (known.is_some(), known.is_some_and(|member| member.account_sha256.is_some()));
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
        if new.role.is_some() && has_account {
            return Err(failure(409, "this role comes from the groups at the identity provider"));
        }
        if new.role.is_some() && !self.has_links() {
            return Err(failure(409, "links are turned off in the configuration"));
        }
        let token = secret().map_err(|e| failure(500, e))?;
        let change = RoleChange {
            person: person.approver.name().to_owned(),
            name: new.name.clone(),
            role: new.role,
            token_sha256: sha256_hex(&token),
            account_sha256: None,
        };
        self.record_role(&change)?;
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

    /// The browser that signs in at the provider. Not the session's cookie, so
    /// that a session lasts until there is another.
    fn flow_cookie(&self) -> String {
        format!("agenttaint_{}_flow", self.port)
    }

    fn no_flow(&self) -> String {
        format!("{}=; Path=/sso; HttpOnly; SameSite=Lax; Max-Age=0", self.flow_cookie())
    }

    /// Whoever the cookie belongs to, as long as they have the role they
    /// signed in with; with the cookie and the proof that a request came from
    /// the page.
    fn signed_in(&self, headers: &Headers) -> Result<Option<(Person, String, String)>, Reply> {
        let Some(cookie) = cookie(headers, &self.cookie_name()) else { return Ok(None) };
        let (digest, csrf) = match self.entrance()?.session(cookie, system_clock()) {
            Some(session) => (session.token_sha256.clone(), session.csrf.clone()),
            None => return Ok(None),
        };
        let mut everybody = self.everybody()?.into_iter();
        let person = everybody.find(|(_, current)| *current == digest);
        Ok(person.map(|(person, _)| (person, cookie.to_owned(), csrf)))
    }

    fn signed_out(&self) -> Reply {
        match (&self.provider, self.has_links()) {
            (None, _) => {
                let text = "Open the address that `agenttaint-gateway dashboard` printed.";
                Reply::text(401, text)
            }
            (Some(_), true) => {
                sign_in_page(401, "If you were given a link, you can open it instead.")
            }
            (Some(_), false) => sign_in_page(401, "Your groups there decide what you may do here."),
        }
    }
}

fn cookie<'a>(headers: &'a Headers, name: &str) -> Option<&'a str> {
    let cookies = headers.get("cookie").unwrap_or_default().split(';');
    cookies.filter_map(|c| c.trim().split_once('=')).find(|(n, _)| *n == name).map(|(_, v)| v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invariant_15_a_session_ends_when_its_time_is_over() {
        let mut entrance = Entrance::default();
        let session = Session { token_sha256: "t".into(), csrf: "c".into(), until: 100 };
        entrance.sessions.insert(sha256_hex("cookie"), session);
        assert!(entrance.session("cookie", 99).is_some());
        assert!(entrance.session("cookie", 100).is_none());
        assert!(entrance.session(&sha256_hex("cookie"), 99).is_none());
        assert!(entrance.session("", 99).is_none());
    }

    #[test]
    fn failures_that_anybody_can_cause_do_not_fill_the_log() {
        let mut entrance = Entrance::default();
        let recorded = |entrance: &mut Entrance, now| {
            (0..100).filter(|_| entrance.is_worth_a_record(now)).count()
        };
        assert_eq!(recorded(&mut entrance, 60_000), 10);
        assert_eq!(recorded(&mut entrance, 119_999), 0);
        assert_eq!(recorded(&mut entrance, 120_000), 10);
    }
}
