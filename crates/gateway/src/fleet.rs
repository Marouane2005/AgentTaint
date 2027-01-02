//! One page for many gateways and tenants, from the logs that a collector
//! keeps on this machine.
//!
//! No approver's key is here, so it cannot answer a held action or stop a
//! session itself. Unless the operator names a way to a gateway, it only looks;
//! with one, it passes on what somebody asks for, and the gateway decides
//! whether to do it. That, every change of who may look, and every reading of
//! a recording is in a log of its own first, signed with its own key.
//!
//! Everybody but the operator sees the tenants they were given and nothing
//! else. A tenant they may not see and one that does not exist are the same to
//! them.

use crate::access::{
    Access, ICON, STYLE, Visit, demand_origin, failure, json_reply, note_deed, parse, protected,
    secret,
};
use crate::collected::{Gateway, Place, Query, Source, Tally, search};
use crate::control::{Choice, ControlConfig, Deed, Line, NoAnswer, Outcome, Request};
use crate::oidc::Provider;
use crate::policy_bundle::BundleFile;
use crate::replay::Replay;
use crate::roles::{People, Person, Right, Role};
use crate::wire::{self, Reply, allow_body, finish, read_request};
use crate::{Approver, SignInConfig, system_clock};
use agent_os_audit_log::{
    Keyring, LogReader, SigningKey, generate_key_pair, is_fresh, read_verifying_key,
};
use agent_os_capabilities::is_id;
use agent_os_contracts::ContractVersion;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::error::Error;
use std::io::{self, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::Duration;

const FILES: [(&str, &str, &str); 6] = [
    ("/", "text/html; charset=utf-8", include_str!("../assets/fleet.html")),
    ("/dashboard.css", "text/css; charset=utf-8", STYLE),
    ("/fleet.css", "text/css; charset=utf-8", include_str!("../assets/fleet.css")),
    ("/shared.js", "text/javascript; charset=utf-8", include_str!("../assets/shared.js")),
    ("/fleet.js", "text/javascript; charset=utf-8", include_str!("../assets/fleet.js")),
    ("/icon.svg", "image/svg+xml", ICON),
];
const MAX_BODY: u64 = 64 << 10;
/// Text from a request that is recorded.
const MAX_NOTED: usize = 64;
const REFRESH: Duration = Duration::from_secs(2);
/// How often everything is verified from the first event again. New events are
/// verified as they are read.
const FULL_CHECK: Duration = Duration::from_secs(30);

/// Which gateways belong to which tenant, by the names that the collector's
/// configuration gives their logs.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetConfig {
    /// The collector's store.
    pub store: PathBuf,
    /// Without contact for longer, a gateway is shown as out of date.
    #[serde(default = "five_minutes")]
    pub stale_after_seconds: u64,
    pub tenants: BTreeMap<String, BTreeMap<String, GatewayConfig>>,
    /// Without it, only links with an access token open the page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<SignInConfig>,
    /// Which tenants each group at the identity provider sees. The role that a
    /// person's groups give counts for all of theirs.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub group_tenants: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    pub public_key: PathBuf,
    /// A copy of the keys that the log is protected with. Without it, the page
    /// shows only what everybody can read in the log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_keys: Option<PathBuf>,
    /// The log of who approves for this gateway, if it is collected as well.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver: Option<ApproverConfig>,
    /// A copy of the gateway's recording, to replay from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording: Option<PathBuf>,
    /// The way to answer and stop there. Needs `approver`, whose key signs what
    /// comes back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<ControlConfig>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproverConfig {
    /// Its name in the collector's configuration.
    pub log: String,
    pub public_key: PathBuf,
}

fn five_minutes() -> u64 {
    300
}

type Failure = Box<dyn Error + Send + Sync>;

/// Writes the page's keys and a configuration without tenants into a new
/// directory.
pub fn init(dir: &Path) -> Result<(), Failure> {
    std::fs::create_dir_all(dir)?;
    generate_key_pair(dir, "fleet")?;
    let config = FleetConfig {
        store: "logs".into(),
        stale_after_seconds: five_minutes(),
        tenants: BTreeMap::new(),
        sign_in: None,
        group_tenants: BTreeMap::new(),
    };
    let mut file = std::fs::File::create_new(dir.join("fleet.json"))?;
    Ok(writeln!(file, "{}", serde_json::to_string_pretty(&config)?)?)
}

/// The configuration, and the gateways it lists.
fn read_config(path: &Path) -> Result<(FleetConfig, Vec<Arc<Gateway>>), Failure> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let config: FleetConfig =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let base = path.parent().unwrap_or(Path::new("."));
    let store = base.join(&config.store);
    let mut logs = HashSet::new();
    let mut source = |name: &str, key: &Path| -> Result<Source, Failure> {
        // It is the name of a folder.
        if !is_id(name) {
            return Err(format!("{name:?} is no name: only letters, digits, - and _").into());
        }
        // Otherwise one tenant could see what belongs to another.
        if !logs.insert(name.to_owned()) {
            return Err(format!("the log {name} is listed twice").into());
        }
        Ok(Source::new(&store, name, read_verifying_key(&base.join(key))?))
    };
    let mut gateways = Vec::new();
    for (tenant, listed) in &config.tenants {
        if !is_id(tenant) {
            return Err(format!("{tenant:?} is no name: only letters, digits, - and _").into());
        }
        for (name, about) in listed {
            let approver = about.approver.as_ref();
            let approver = approver.map(|a| source(&a.log, &a.public_key)).transpose()?;
            let control = about.control.clone().map(|control| {
                let approver = approver.as_ref().ok_or("`control` needs `approver`")?;
                Line::new(control, approver.key())
            });
            let keys = about.log_keys.as_ref().map(|file| Keyring::read(&base.join(file)));
            gateways.push(Arc::new(Gateway {
                tenant: tenant.clone(),
                log: source(name, &about.public_key)?.with_keys(keys.transpose()?),
                approver,
                recording: about.recording.as_ref().map(|file| base.join(file)),
                control: control.transpose().map_err(|e| format!("{name}: {e}"))?,
            }));
        }
    }
    Ok((config, gateways))
}

/// A gateway, as `tenant/name`, and why it did not take a bundle if it did not.
pub type Delivery = (String, Result<(), String>);

/// Hands a policy bundle to every gateway of `tenant` with the name `gateway`,
/// or to all if neither is given, and says what came of it. Each gateway checks
/// the bundle itself, against the publishers that its own configuration names.
pub fn push(
    path: &Path,
    key: SigningKey,
    operator: &str,
    (tenant, gateway): (Option<&str>, Option<&str>),
    bundle: &str,
) -> Result<Vec<Delivery>, Failure> {
    let (_, gateways) = read_config(path)?;
    BundleFile::parse(bundle)?;
    let operator = Approver::recording(key, operator, path.parent().unwrap_or(Path::new(".")));
    let wanted = |g: &&Arc<Gateway>| g.is_called(tenant, gateway);
    let results = gateways.iter().filter(wanted).map(|gateway| {
        let deed = Deed::InstallPolicy { bundle: bundle.to_owned() };
        let result = deliver(&operator, operator.name(), Role::Admin, gateway, deed);
        let name = format!("{}/{}", gateway.tenant, gateway.name());
        (name, result.map(|_| ()).map_err(|(_, why)| why))
    });
    let results: Vec<_> = results.collect();
    if results.is_empty() {
        return Err("there is no such gateway".into());
    }
    Ok(results)
}

/// What the page's own log says about who may look.
struct Own {
    reader: LogReader,
    people: People,
    /// The first failure. Stays until the process is restarted.
    broken: Option<String>,
}

pub struct Fleet {
    gateways: Vec<Arc<Gateway>>,
    stale_after: Duration,
    operator: Approver,
    access: Access,
    own: Mutex<Own>,
    /// Held during a replay, which takes a processor and much memory.
    replaying: Mutex<()>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct At {
    gateway: String,
    sequence: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewRole {
    name: String,
    role: Option<Role>,
    #[serde(default)]
    tenants: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    gateway: String,
    decision_id: String,
    /// What the person was looking at.
    action_digest: String,
    answer: Choice,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stop {
    gateway: String,
    session: String,
}

/// What a request asks to see.
#[derive(Default)]
struct Asked {
    tenant: Option<String>,
    gateway: Option<String>,
    /// Seconds back from now. None is everything.
    last: Option<u64>,
    query: Query,
}

impl Asked {
    fn parse(query: &str) -> Result<Self, Reply> {
        let mut asked = Self::default();
        let mut seen = HashSet::new();
        for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
            // One that is not understood must not lead to another answer.
            let wrong = || failure(400, format!("{name} is not understood"));
            if !seen.insert(name.to_string()) {
                return Err(wrong());
            }
            if value.is_empty() {
                continue;
            }
            match &*name {
                "tenant" => asked.tenant = Some(value.into_owned()),
                "gateway" => asked.gateway = Some(value.into_owned()),
                "last" => asked.last = Some(value.parse().map_err(|_| wrong())?),
                "text" => asked.query.text = value.into_owned(),
                "session" => asked.query.session = Some(value.into_owned()),
                "waiting" => asked.query.waiting = value.parse().map_err(|_| wrong())?,
                "before" => asked.query.before = Some(Place::parse(&value).ok_or_else(wrong)?),
                "verdict" => {
                    let verdict = serde_json::from_value(Value::from(&*value));
                    asked.query.verdict = Some(verdict.map_err(|_| wrong())?);
                }
                _ => return Err(wrong()),
            }
        }
        Ok(asked)
    }
}

impl Fleet {
    /// Prepares the page and returns it with the URL that opens it. Its log,
    /// `control.log`, is kept next to the configuration.
    pub fn new(
        listener: &TcpListener,
        path: &Path,
        key: SigningKey,
        operator: &str,
    ) -> Result<(Self, String), Failure> {
        let base = path.parent().unwrap_or(Path::new("."));
        let (mut config, gateways) = read_config(path)?;
        let mut named = config.group_tenants.values().flatten();
        if let Some(tenant) = named.find(|tenant| !config.tenants.contains_key(*tenant)) {
            return Err(format!("group_tenants has {tenant:?}, which is no tenant").into());
        }
        if let Some(sign_in) = &mut config.sign_in {
            sign_in.settle(base)?;
        }
        let provider = config.sign_in.map(|s| Provider::for_fleet(s, config.group_tenants));
        let operator = Approver::recording(key, operator, base);
        let (access, url) = Access::new(listener, operator.clone(), provider.transpose()?)?;
        let own = Own {
            reader: LogReader::new(operator.log(), operator.log_key()),
            people: People::default(),
            broken: None,
        };
        let page = Self {
            gateways,
            stale_after: Duration::from_secs(config.stale_after_seconds),
            operator,
            access,
            own: Mutex::new(own),
            replaying: Mutex::new(()),
        };
        Ok((page, url))
    }

    /// Serves the page until the process ends.
    pub fn serve(self, listener: &TcpListener) -> io::Result<()> {
        for gateway in &self.gateways {
            gateway.follow(REFRESH, FULL_CHECK)?;
        }
        let page = Arc::new(self);
        let checker = Arc::clone(&page);
        std::thread::Builder::new().spawn(move || {
            while checker.check_own_log().is_ok() {
                std::thread::sleep(FULL_CHECK);
            }
        })?;
        wire::serve(listener, move |stream| {
            let reply = protected(page.route(&stream).unwrap_or_else(|reply| reply));
            let _ = reply.send(&mut &stream);
            finish(&stream);
        })
    }

    fn own(&self) -> Result<MutexGuard<'_, Own>, Reply> {
        self.own.lock().map_err(|_| failure(500, "the page failed; restart it"))
    }

    /// Who may look, up to now.
    fn fresh_own(&self) -> Result<MutexGuard<'_, Own>, Reply> {
        let mut own = self.own()?;
        if own.broken.is_some() || (is_fresh(self.operator.log()) && own.reader.is_unread()) {
            return Ok(own);
        }
        let mut next = own.reader.clone();
        let mut new = Vec::new();
        match next.read_new(|record| new.push(record.clone())) {
            Ok(_) => {
                new.iter().for_each(|record| own.people.restore(record));
                own.reader = next;
            }
            Err(error) => own.broken = Some(error.to_string()),
        }
        Ok(own)
    }

    /// Finds changes to what was already read.
    fn check_own_log(&self) -> Result<(), Reply> {
        let log = self.operator.log();
        if is_fresh(log) {
            return Ok(());
        }
        let result = LogReader::new(log, self.operator.log_key()).read_new(|_| {});
        if let Err(error) = result {
            self.own()?.broken.get_or_insert(error.to_string());
        }
        Ok(())
    }

    fn people(&self) -> Result<People, Reply> {
        let own = self.fresh_own()?;
        // What they may see comes from a log that cannot be relied on, so that
        // leaves only the operator.
        Ok(if own.broken.is_some() { People::default() } else { own.people.clone() })
    }

    fn route(&self, stream: &TcpStream) -> Result<Reply, Reply> {
        let mut request = read_request(BufReader::new(stream))?
            .ok_or_else(|| Reply::text(400, "no request was sent"))?;
        if !wire::is_local(&request.headers, self.access.port()) {
            return Err(Reply::text(403, "requests must come from this machine"));
        }
        let (path, query) = request.target.split_once('?').unwrap_or((&request.target, ""));
        if path.starts_with("/sso/") && self.fresh_own()?.broken.is_some() {
            return Err(Reply::text(503, "The log of this page does not verify."));
        }
        let asked = (request.method.as_str(), path, query);
        if let Some(reply) =
            self.access.answer_anybody(asked, &request.headers, &|| self.people())?
        {
            return Ok(reply);
        }
        let visit = self.access.signed_in(&request.headers, &self.people()?)?;
        let person = &visit.person;
        if request.method == "GET" {
            if let Some((_, kind, text)) = FILES.iter().find(|(name, ..)| *name == path) {
                return Ok(Reply::new(200, kind, *text));
            }
        }
        match (request.method.as_str(), path) {
            ("GET", "/api/fleet") => self.overview(&visit, &Asked::parse(query)?),
            ("GET", "/api/search") => self.search(person, Asked::parse(query)?),
            ("GET", "/api/people") => self.show_people(person),
            ("POST", path) if path.starts_with("/api/") => {
                let path = path.to_owned();
                demand_origin(&request.headers, &visit.csrf)?;
                allow_body(&request.headers, stream).map_err(wire::WireError::from)?;
                let body = request.body.read_all(MAX_BODY)?;
                self.act(&visit, &path, &body)
            }
            ("GET" | "POST", _) => Err(Reply::text(404, "not found")),
            _ => Err(Reply::text(405, "method not allowed")),
        }
    }

    fn act(&self, visit: &Visit, path: &str, body: &[u8]) -> Result<Reply, Reply> {
        let person = &visit.person;
        let demand = |right| self.access.demand(person, right);
        match path {
            "/api/sign-out" => self.access.sign_out(visit),
            "/api/moment" => {
                demand(Right::Replay)?;
                self.moment(person, &parse(body)?)
            }
            "/api/people" => {
                demand(Right::ManagePeople)?;
                self.change_role(person, &parse(body)?)
            }
            "/api/answer" => {
                demand(Right::Answer)?;
                self.answer(person, parse(body)?)
            }
            "/api/stop" => {
                demand(Right::Stop)?;
                self.stop(person, parse(body)?)
            }
            _ => Err(Reply::text(404, "not found")),
        }
    }

    /// Whether somebody asked for more than they see is on record. The answer
    /// does not say whether it is there.
    fn refuse(&self, person: &Person, tenant: Option<&str>, gateway: Option<&str>) -> Reply {
        let short =
            |text: Option<&str>| text.map(|t| t.chars().take(MAX_NOTED).collect::<String>());
        let detail = json!({ "tenant": short(tenant), "gateway": short(gateway) });
        match self.access.note(person, "refused", &detail) {
            Ok(()) => failure(404, "there is no such tenant or gateway"),
            Err(reply) => reply,
        }
    }

    fn visible(&self, person: &Person) -> impl Iterator<Item = &Gateway> {
        self.gateways.iter().map(Arc::as_ref).filter(|gateway| person.sees(&gateway.tenant))
    }

    /// The only way to a gateway: those that the person may see and asked for.
    fn select(
        &self,
        person: &Person,
        tenant: Option<&str>,
        gateway: Option<&str>,
    ) -> Result<Vec<&Gateway>, Reply> {
        let wanted = |g: &&Gateway| g.is_called(tenant, gateway);
        let found: Vec<_> = self.visible(person).filter(wanted).collect();
        if found.is_empty() && (tenant.is_some() || gateway.is_some()) {
            return Err(self.refuse(person, tenant, gateway));
        }
        Ok(found)
    }

    fn overview(&self, visit: &Visit, asked: &Asked) -> Result<Reply, Reply> {
        let person = &visit.person;
        let selected = self.select(person, asked.tenant.as_deref(), asked.gateway.as_deref())?;
        let now = system_clock();
        let since = since(asked.last, now);
        let since = since.or_else(|| selected.iter().filter_map(|g| g.begins()).min());
        let since = since.unwrap_or(now);
        let mut total = Tally::default();
        let mut tenants: BTreeMap<&str, (Tally, Vec<Value>)> = BTreeMap::new();
        for gateway in selected {
            let tally = gateway.tally(since, now);
            let (sum, described) = tenants.entry(&gateway.tenant).or_default();
            if let Some(tally) = &tally {
                sum.add(tally);
                total.add(tally);
            }
            described.push(gateway.describe(self.stale_after, now, tally.as_ref()));
        }
        let mut choices: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for gateway in self.visible(person) {
            choices.entry(&gateway.tenant).or_default().push(gateway.name());
        }
        let tenants = tenants.into_iter().map(|(name, (tally, gateways))| {
            json!({ "name": name, "metrics": tally.json(), "gateways": gateways })
        });
        Ok(json_reply(
            200,
            &json!({
                "csrf": visit.csrf,
                "me": {
                    "name": person.approver.name(), "role": person.role,
                    "may": self.rights(person, person.role),
                },
                "now": now,
                "since": since,
                "stale_after": self.stale_after.as_secs(),
                "own_log": self.own()?.broken,
                "choices": choices,
                "tenants": tenants.collect::<Vec<_>>(),
                "total": total.json(),
            }),
        ))
    }

    fn search(&self, person: &Person, asked: Asked) -> Result<Reply, Reply> {
        let selected = self.select(person, asked.tenant.as_deref(), asked.gateway.as_deref())?;
        let since = since(asked.last, system_clock()).unwrap_or(0);
        Ok(json_reply(200, &search(&selected, &Query { since, ..asked.query })))
    }

    /// Everything that was known at one event, from the gateway's recording.
    fn moment(&self, person: &Person, at: &At) -> Result<Reply, Reply> {
        let selected = self.select(person, None, Some(&at.gateway))?;
        let gateway = selected.first().ok_or_else(|| failure(404, "there is no such gateway"))?;
        let Some(recording) = &gateway.recording else {
            return Err(failure(409, "its recording is not on this machine"));
        };
        if !gateway.is_shown() {
            return Err(failure(409, "its log does not verify"));
        }
        let detail = json!({ "gateway": at.gateway, "sequence": at.sequence });
        self.access.note(person, "read_recording", &detail)?;
        let _one = match self.replaying.try_lock() {
            Err(TryLockError::WouldBlock) => {
                return Err(failure(503, "another replay is running; try again"));
            }
            // It holds nothing that a panic could have left half done.
            Err(TryLockError::Poisoned(lock)) => lock.into_inner(),
            Ok(lock) => lock,
        };
        Replay::open_running(&gateway.log.log(), gateway.log.key(), recording)
            .and_then(|replay| replay.with_keys(gateway.log.keys()).moment(at.sequence))
            .map(|moment| json_reply(200, &json!(moment)))
            .map_err(|e| failure(422, e))
    }

    /// What a role allows on this page. To answer and stop counts only where the
    /// person sees a gateway that can be reached for it.
    fn rights(&self, person: &Person, role: Role) -> Vec<Right> {
        let has_control = self.visible(person).any(|gateway| gateway.control.is_some());
        let rights = role.rights().iter().copied();
        let here = rights.filter(|right| match right {
            Right::Replay | Right::ManagePeople => true,
            Right::Answer | Right::Stop => has_control,
            Right::Simulate | Right::EditPolicy => false,
        });
        here.collect()
    }

    fn answer(&self, person: &Person, asked: Answer) -> Result<Reply, Reply> {
        let selected = self.select(person, None, Some(&asked.gateway))?;
        let gateway = selected.first().ok_or_else(|| failure(404, "there is no such gateway"))?;
        if !gateway.is_reliable() {
            return Err(failure(409, "its log is not intact, so nothing can be answered"));
        }
        let Answer { answer, decision_id, action_digest, .. } = asked;
        // The page shows only this, so nobody can have seen anything else.
        let known = gateway.open_questions().remove(&decision_id);
        let (session, _) = known
            .filter(|(_, digest)| *digest == action_digest)
            .ok_or_else(|| failure(404, "no held decision with this id is waiting"))?;
        // The gateway cannot tell what this page was able to show.
        if answer == Choice::Approve && !gateway.is_visible(&decision_id) {
            return Err(failure(409, "what this action is cannot be seen here; it can be denied"));
        }
        let id = decision_id.clone();
        let session = session.to_string();
        let deed = Deed::Answer { answer, decision_id, action_digest, session };
        let reply = self.pass_on(person, gateway, deed)?;
        gateway.note_answer(&id);
        Ok(reply)
    }

    /// Possible even if the logs are not intact: it only takes something away.
    fn stop(&self, person: &Person, asked: Stop) -> Result<Reply, Reply> {
        let selected = self.select(person, None, Some(&asked.gateway))?;
        let gateway = selected.first().ok_or_else(|| failure(404, "there is no such gateway"))?;
        if !gateway.has_session(&asked.session) {
            return Err(failure(404, "there is no such session"));
        }
        let deed = Deed::Stop { session: asked.session.clone() };
        let reply = self.pass_on(person, gateway, deed)?;
        gateway.note_stop(&asked.session);
        Ok(reply)
    }

    /// [`deliver`] for somebody on the page.
    fn pass_on(&self, person: &Person, gateway: &Gateway, deed: Deed) -> Result<Reply, Reply> {
        deliver(&self.operator, person.approver.name(), person.role, gateway, deed)
            .map(|minutes| json_reply(200, &json!({ "minutes": minutes })))
            .map_err(|(code, why)| failure(code, why))
    }

    /// Those who see nothing that the person does not see.
    fn show_people(&self, person: &Person) -> Result<Reply, Reply> {
        let everybody = self.access.everybody(&self.people()?);
        let known = everybody.iter().filter(|(other, _)| {
            other.is_operator || other.tenants.iter().all(|tenant| person.sees(tenant))
        });
        let people = known.map(|(other, _)| {
            json!({
                "name": other.approver.name(), "role": other.role,
                "tenants": other.tenants, "is_operator": other.is_operator,
                "has_account": other.has_account,
            })
        });
        let roles = Role::ALL.map(|role| json!({ "role": role, "may": self.rights(person, role) }));
        let people: Vec<_> = people.collect();
        let links = self.access.has_links();
        Ok(json_reply(200, &json!({ "people": people, "roles": roles, "links": links })))
    }

    /// Nobody gives, or takes away, more than they have.
    fn change_role(&self, person: &Person, new: &NewRole) -> Result<Reply, Reply> {
        let known: BTreeSet<_> = self.visible(person).map(|g| g.tenant.as_str()).collect();
        if let Some(other) = new.tenants.iter().find(|t| !known.contains(t.as_str())) {
            return Err(self.refuse(person, Some(other), None));
        }
        if new.role.is_some() && new.tenants.is_empty() {
            return Err(failure(422, "choose what they may see"));
        }
        let roles = || {
            let people = self.people()?;
            let known = people.get(&new.name);
            if known.is_some_and(|m| !m.tenants.iter().all(|tenant| person.sees(tenant))) {
                return Err(match new.role {
                    Some(_) => failure(422, "this name is taken"),
                    None => failure(404, "nobody has this name"),
                });
            }
            Ok(people)
        };
        let tenants = new.role.map(|_| new.tenants.clone()).unwrap_or_default();
        self.access.change_role(person, &roles, &new.name, new.role, tenants)
    }
}

/// Records what somebody asks of a gateway, sends it there, and records what
/// came of it. Only what the gateway says it did is a success. An error has a
/// status and says why.
fn deliver(
    operator: &Approver,
    person: &str,
    role: Role,
    gateway: &Gateway,
    deed: Deed,
) -> Result<Option<u64>, (u16, String)> {
    let Some(line) = &gateway.control else {
        return Err((409, "this gateway can only be looked at from here".into()));
    };
    let _one = match line.busy.try_lock() {
        Err(TryLockError::WouldBlock) => {
            return Err((503, "another request to it is under way; try again".into()));
        }
        // It holds nothing that a panic could have left half done.
        Err(TryLockError::Poisoned(lock)) => lock.into_inner(),
        Ok(lock) => lock,
    };
    let request = Request {
        contract_version: ContractVersion::CURRENT,
        id: secret().map_err(|e| (500, e.to_string()))?,
        tenant: gateway.tenant.clone(),
        gateway: gateway.name().to_owned(),
        person: person.to_owned(),
        role,
        deed,
        expires_at_ms: line.expiry(),
    };
    let note = |action: &str, outcome: &[(&str, &str)]| {
        note_deed(operator, Some(person), Some(role), action, &request.detail(outcome))
    };
    note(request.deed.name(), &[]).map_err(|e| (500, e.to_string()))?;
    let (outcome, reason, result) = match line.send(&request, operator) {
        Ok(Outcome::Done { minutes }) => ("done", None, Ok(minutes)),
        Ok(Outcome::Refused { reason }) => {
            // Some reasons are codes, others are sentences.
            let why = if is_id(&reason) { reason.replace('-', " ") } else { reason.clone() };
            ("refused", Some(reason), Err((409, format!("the gateway refused: {why}"))))
        }
        Err(NoAnswer::NotSent(why)) => {
            let text = "the gateway cannot be reached, and nothing was done";
            ("not_sent", Some(why), Err((502, text.to_owned())))
        }
        Err(NoAnswer::Unconfirmed(why)) => {
            let text = format!("{why}. It may have been done all the same; see its own log");
            ("unknown", Some(why.to_owned()), Err((502, text)))
        }
    };
    let mut came = vec![("outcome", outcome)];
    came.extend(reason.as_deref().map(|reason| ("reason", reason)));
    note("control_outcome", &came)
        .map_err(|_| (500, format!("the outcome is \"{outcome}\", but could not be recorded")))?;
    result
}

/// Where a time range begins.
fn since(last: Option<u64>, now: u64) -> Option<u64> {
    last.map(|seconds| now.saturating_sub(seconds.saturating_mul(1000)))
}
