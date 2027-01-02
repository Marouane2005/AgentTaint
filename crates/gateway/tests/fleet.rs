//! The page for many gateways, over real sockets: what is counted and found,
//! what is left out because it cannot be relied on, and who sees what.
#![cfg(unix)]
#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

mod support;

use agent_os_audit_log::{
    AuditLog, Keyring, Mode, SigningKey, open_statement, read_verifying_key, sign_statement,
    verify_log,
};
use agent_os_contracts::*;
use agent_os_gateway::fleet::{Fleet, init, push};
use agent_os_gateway::mcp_http::bind;
use agent_os_gateway::policy_bundle::{BundleFile, PolicyBundle};
use agent_os_gateway::{Approver, Config, McpFirewall, Route, apply, system_clock};
use agent_os_policy_engine::PolicyConfig;
use serde_json::{Value, json};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use support::net::{body, header, send, status, with_length};
use support::provider::{Browser, CLIENT, Provider, SECRET};
use support::*;
use tempfile::TempDir;

const HOUR: u64 = 3_600_000;

/// A machine that logs are collected on.
struct Yard {
    dir: TempDir,
    tenants: Value,
    /// Whatever else is in the configuration.
    more: Value,
    now: u64,
}

fn log_key(name: &str) -> SigningKey {
    let digest = hex_bytes(&sha256_hex(name));
    SigningKey::from_bytes(&digest)
}

fn hex_bytes(text: &str) -> [u8; 32] {
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

/// One event: session, kind, payload, decision id and time.
type Event = (&'static str, EventKind, Value, Option<String>, u64);

fn decision(session: &'static str, to: &str, verdict: Verdict, time: u64, us: u64) -> Event {
    let request = ActionRequest { session_id: session.into(), ..mail(to) };
    let id = format!("{session}-{to}-{time}");
    let decided = PolicyDecision {
        decision_id: id.clone(),
        verdict,
        ..PolicyDecision::fail_closed(&request, 0, "p", "high-risk")
    };
    let record = DecisionRecord {
        decision: decided,
        action: request,
        approval: None,
        capabilities: Vec::new(),
        decided_in_us: Some(us),
        reserved: None,
        shortages: Vec::new(),
    };
    (session, EventKind::Decision, json!(record), Some(id), time)
}

impl Yard {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        init(dir.path()).unwrap();
        Self { dir, tenants: json!({}), more: json!({}), now: system_clock() }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn log(&self, name: &str) -> PathBuf {
        self.path(&format!("logs/{name}/audit.log"))
    }

    /// Adds to a log as if a collector had fetched it now.
    fn collect(&self, name: &str, events: &[Event]) {
        fs::create_dir_all(self.path(&format!("logs/{name}"))).unwrap();
        let mut log = AuditLog::open(&self.log(name), log_key(name), 4, 0, |_| {}).unwrap();
        for (session, kind, payload, id, time) in events {
            log.append(session, *kind, payload, id.as_deref(), *time).unwrap();
        }
        self.contact(name, system_clock(), None);
    }

    fn contact(&self, name: &str, at: u64, alarm: Option<&str>) {
        let status = CollectionStatus {
            contract_version: ContractVersion::CURRENT,
            tried_at_ms: at,
            contact_at_ms: Some(at),
            error: None,
            alarm: alarm.map(|error| CollectionAlarm { at_ms: at, error: error.into() }),
        };
        let file = self.path(&format!("logs/{name}/status.json"));
        fs::write(file, serde_json::to_string(&status).unwrap()).unwrap();
    }

    fn public_key(&self, name: &str) -> String {
        let key = log_key(name).verifying_key().to_bytes().map(|b| format!("{b:02x}"));
        fs::write(self.path(&format!("{name}.pub")), key.concat()).unwrap();
        format!("{name}.pub")
    }

    fn gateway(&mut self, tenant: &str, name: &str, events: &[Event]) {
        self.tenants[tenant][name] = json!({"public_key": self.public_key(name)});
        self.collect(name, events);
    }

    fn write_config(&self) {
        let mut config = json!({"store": "logs", "tenants": self.tenants});
        config.as_object_mut().unwrap().extend(self.more.as_object().unwrap().clone());
        fs::write(self.path("fleet.json"), config.to_string()).unwrap();
    }

    fn start(&self) -> Result<(SocketAddr, String), String> {
        let key = agent_os_audit_log::read_signing_key(&self.path("fleet.key")).unwrap();
        let listener = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = listener.local_addr().unwrap();
        let (page, url) = Fleet::new(&listener, &self.path("fleet.json"), key, "dana")
            .map_err(|e| e.to_string())?;
        std::thread::spawn(move || page.serve(&listener));
        Ok((address, url.split_once("token=").map_or("", |(_, token)| token).to_owned()))
    }

    /// The operator, on a page that has read everything there is.
    fn open(&self) -> Visitor {
        self.write_config();
        let (address, token) = self.start().unwrap();
        let page = Visitor::enter(address, &token);
        page.until("everything is verified", |seen| {
            gateways(seen).iter().all(|g| {
                // An approver who never did anything has no log yet.
                let is_new = g["checked_at"] == 0 && g["metrics"]["last_event"].is_u64();
                g["checked_at"] != 0 || g["state"] == "broken" || is_new
            })
        });
        page
    }

    fn own_log(&self) -> Vec<Value> {
        let log = fs::read_to_string(self.path("control.log")).unwrap();
        log.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }
}

fn gateways(seen: &Value) -> Vec<Value> {
    let tenants = seen["tenants"].as_array().unwrap();
    tenants.iter().flat_map(|t| t["gateways"].as_array().unwrap().clone()).collect()
}

struct Visitor {
    address: SocketAddr,
    cookie: String,
}

impl Visitor {
    fn enter(address: SocketAddr, token: &str) -> Self {
        let ask = format!("GET /?token={token} HTTP/1.1\r\nHost: {address}\r\n\r\n");
        let answer = send(address, &ask);
        assert_eq!((status(&answer), header(&answer, "location")), (303, Some("/")), "{answer}");
        let cookie = header(&answer, "set-cookie").unwrap().split(';').next().unwrap().to_owned();
        Self { address, cookie }
    }

    fn invite(&self, name: &str, role: &str, tenants: &[&str]) -> Self {
        let new = json!({"name": name, "role": role, "tenants": tenants});
        let (code, answer) = self.call("/api/people", &new);
        assert_eq!(code, 200, "{answer}");
        Self::enter(self.address, answer["token"].as_str().unwrap())
    }

    fn raw(&self, path: &str) -> String {
        let Self { address, cookie } = self;
        send(
            *address,
            &format!("GET {path} HTTP/1.1\r\nHost: {address}\r\nCookie: {cookie}\r\n\r\n"),
        )
    }

    fn get(&self, path: &str) -> (u16, Value) {
        let answer = self.raw(path);
        (status(&answer), serde_json::from_str(body(&answer)).unwrap_or_default())
    }

    fn fleet(&self, query: &str) -> Value {
        let (code, answer) = self.get(&format!("/api/fleet?{query}"));
        assert_eq!(code, 200, "{answer}");
        answer
    }

    /// Everything that is found, page by page.
    fn search(&self, query: &str) -> Vec<Value> {
        let (mut found, mut before) = (Vec::new(), String::new());
        loop {
            let (code, answer) = self.get(&format!("/api/search?{query}&before={before}"));
            assert_eq!(code, 200, "{answer}");
            found.extend(answer["events"].as_array().unwrap().clone());
            match answer["next"].as_str() {
                Some(next) => before = next.to_owned(),
                None => return found,
            }
        }
    }

    fn post(&self, path: &str, csrf: &str, content: &Value) -> (u16, Value) {
        let Self { address, cookie } = self;
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: {address}\r\nCookie: {cookie}\r\n\
             Origin: http://{address}\r\nX-CSRF-Token: {csrf}\r\n"
        );
        let answer = send(*address, &with_length(&head, &content.to_string()));
        (status(&answer), serde_json::from_str(body(&answer)).unwrap_or_default())
    }

    fn call(&self, path: &str, content: &Value) -> (u16, Value) {
        self.post(path, self.fleet("")["csrf"].as_str().unwrap(), content)
    }

    #[track_caller]
    fn until(&self, what: &str, is_so: impl Fn(&Value) -> bool) -> Value {
        for _ in 0..200 {
            let seen = self.fleet("");
            if is_so(&seen) {
                return seen;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("{what} did not happen: {}", self.fleet(""));
    }
}

/// Two tenants, the first with two gateways.
fn two_tenants() -> Yard {
    let mut yard = Yard::new();
    let now = yard.now;
    use Verdict::*;
    yard.gateway(
        "acme",
        "berlin",
        &[
            decision("s1", "old@acme.example", Block, now - 30 * HOUR, 900),
            decision("s1", "bob@acme.example", Allow, now - 3000, 100),
            decision("s1", "eve@evil.example", Confirm, now - 1000, 300),
        ],
    );
    yard.gateway("acme", "lagos", &[decision("s1", "lee@acme.example", Allow, now - 2000, 200)]);
    yard.gateway(
        "globex",
        "osaka",
        &[decision("s9", "kim@globex.example", Block, now - 1500, 400)],
    );
    yard
}

#[test]
fn metrics_add_up_per_gateway_tenant_and_time() {
    let mut yard = two_tenants();
    // What the approver's log has: one answer, and the end of a session.
    let id = format!("s1-eve@evil.example-{}", yard.now - 1000);
    let more = [("s2", "x@acme.example", yard.now - 900), ("s3", "y@acme.example", yard.now - 800)];
    let more = more.map(|(s, to, at)| decision(s, to, Verdict::Confirm, at, 500));
    yard.collect("berlin", &more);
    let key = yard.public_key("berlin-approver");
    yard.tenants["acme"]["berlin"]["approver"] =
        json!({"log": "berlin-approver", "public_key": key});
    yard.collect(
        "berlin-approver",
        &[
            (
                "s1",
                EventKind::ApprovalGranted,
                json!({"approver": "dana"}),
                Some(id),
                yard.now - 10,
            ),
            ("s2", EventKind::SessionStopped, json!({"approver": "dana"}), None, yard.now - 5),
        ],
    );
    let page = yard.open();

    let all = page.fleet("");
    let total = &all["total"];
    assert_eq!((&total["decisions"], &total["allowed"]), (&json!(7), &json!(2)));
    assert_eq!((&total["held"], &total["blocked"]), (&json!(3), &json!(2)));
    // One was approved, one belongs to a stopped session, one is left.
    assert_eq!((&total["approved"], &total["waiting"]), (&json!(1), &json!(1)));
    // 100, 200, 300, 400, 500, 500, 900
    assert_eq!((&total["p50_us"], &total["p99_us"]), (&json!(400), &json!(900)));
    let slots = total["slots"].as_array().unwrap();
    let counted = slots.iter().flat_map(|s| s.as_array().unwrap()).filter_map(Value::as_u64);
    assert_eq!((slots.len(), counted.sum::<u64>()), (24, 7));

    let recent = page.fleet("last=86400&tenant=acme");
    assert_eq!(recent["total"]["decisions"], 5);
    assert_eq!(recent["tenants"][0]["metrics"], recent["total"]);
    assert_eq!(recent["tenants"].as_array().unwrap().len(), 1);
    let lagos = page.fleet("gateway=lagos");
    assert_eq!((&lagos["total"]["decisions"], &lagos["total"]["p99_us"]), (&json!(1), &json!(200)));
    assert_eq!(lagos["choices"], json!({"acme": ["berlin", "lagos"], "globex": ["osaka"]}));
    assert!(gateways(&all).iter().all(|g| g["state"] == "ok" && g["contact"].is_u64()));

    // What is collected later is counted without being asked for.
    yard.collect("osaka", &[decision("s9", "new@globex.example", Verdict::Allow, yard.now, 1)]);
    page.until("the new decision is counted", |seen| seen["total"]["decisions"] == 8);
}

#[test]
fn a_search_goes_through_all_logs_in_order() {
    let mut yard = Yard::new();
    let now = yard.now;
    let mut names = Vec::new();
    for (at, name) in ["berlin", "lagos", "osaka"].into_iter().enumerate() {
        // Every time is there three times, in three logs.
        let events: Vec<_> = (0..70)
            .map(|n| {
                let verdict = if n % 10 == 0 { Verdict::Block } else { Verdict::Allow };
                let to = format!("user{n}@{name}.example");
                names.push(to.clone());
                decision(
                    if at == 0 { "s1" } else { "s2" },
                    &to,
                    verdict,
                    now - 70_000 + n * 1000,
                    1,
                )
            })
            .collect();
        yard.gateway("acme", name, &events);
    }
    let page = yard.open();
    let all = page.search("");
    let to = |event: &Value| event["payload"]["action"]["arguments"]["to"]["value"].clone();
    let mut found: Vec<_> = all.iter().map(|e| to(e).as_str().unwrap().to_owned()).collect();
    let times: Vec<_> = all.iter().map(|e| e["time"].as_u64().unwrap()).collect();
    assert!(times.is_sorted_by(|a, b| a >= b));
    found.sort();
    names.sort();
    assert_eq!(found, names, "one is missing or there twice");

    assert_eq!(page.search("verdict=BLOCK").len(), 21);
    assert_eq!(page.search("verdict=CONFIRM").len(), 0);
    assert_eq!(page.search("text=USER7%40&verdict=ALLOW").len(), 3);
    assert_eq!(page.search("text=lagos.example").len(), 70);
    assert_eq!(page.search("gateway=lagos&text=berlin").len(), 0);
    assert_eq!(page.search("session=s1").len(), 70);
    assert_eq!(page.search("session=s").len(), 0);
    // `last` is measured from the clock at the search, and these events are one
    // second apart. An event within that second of the edge can fall either way.
    let before = system_clock();
    let recent = page.search("last=11");
    let after = system_clock();
    for event in &all {
        let time = event["time"].as_u64().unwrap();
        let name = to(event).as_str().unwrap().to_owned();
        let seen = recent.iter().any(|found| to(found) == name);
        if time >= after.saturating_sub(11_000) {
            assert!(seen, "{name} is inside the last 11 seconds");
        }
        if time < before.saturating_sub(11_000) {
            assert!(!seen, "{name} is older than the last 11 seconds");
        }
    }
    assert!(!recent.is_empty());
    // Two characters are in every digest. Names of fields are not text.
    let digest = all[0]["payload"]["decision"]["action_digest"].as_str().unwrap();
    assert_eq!(page.search(&format!("text={}", &digest[..2])).len(), 0);
    assert_eq!(page.search(&format!("text={}", &digest[..12])).len(), 1);
    assert_eq!(page.search("text=reason_code").len(), 0);

    for wrong in ["verdict=allow", "before=x", "last=-1", "tennant=acme", "tenant=a&tenant=b"] {
        for path in ["fleet", "search"] {
            assert_eq!(page.get(&format!("/api/{path}?{wrong}")).0, 400, "{wrong}");
        }
    }
}

#[test]
fn invariant_07_nothing_is_shown_from_a_log_that_does_not_verify() {
    let yard = two_tenants();
    // Without the key, somebody can still make a chain that is right in itself.
    let forged = decision("s1", "forged@acme.example", Verdict::Allow, yard.now, 1);
    let files = ["audit.log", "audit.log.head", "audit.log.checkpoints"];
    let files = files.map(|name| yard.path("logs/lagos").join(name));
    let good = files.clone().map(|file| fs::read(file).unwrap_or_default());
    fs::remove_file(&files[0]).unwrap();
    fs::remove_file(&files[1]).unwrap();
    yard.collect("lagos", &[forged]);
    fs::write(&files[1], &good[1]).unwrap();
    let page = yard.open();

    let state = |seen: &Value, name: &str| {
        let gateway = gateways(seen).into_iter().find(|g| g["name"] == name).unwrap();
        (gateway["state"].as_str().unwrap().to_owned(), gateway)
    };
    let (found, lagos) = state(&page.fleet(""), "lagos");
    assert_eq!((found.as_str(), &lagos["metrics"]), ("broken", &Value::Null));
    assert!(lagos["detail"].is_string());
    assert_eq!(page.fleet("")["total"]["decisions"], 4);
    assert_eq!(page.search("text=forged").len(), 0);
    assert_eq!(page.get("/api/search").1["left_out"], json!(["lagos"]));
    // Putting it right again does not help: it was changed twice.
    fs::write(&files[0], &good[0]).unwrap();
    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(state(&page.fleet(""), "lagos").0, "broken");

    // Changed after it was verified, and before the next full check.
    assert_eq!(page.search("text=bob").len(), 1);
    let log = fs::read_to_string(yard.log("berlin")).unwrap();
    fs::write(yard.log("berlin"), log.replace("bob@", "eve@")).unwrap();
    let (_, answer) = page.get("/api/search?text=acme.example");
    assert_eq!((&answer["events"], &answer["left_out"]), (&json!([]), &json!(["berlin", "lagos"])));
    let seen = page.fleet("");
    assert_eq!(
        (state(&seen, "berlin").0.as_str(), &seen["total"]["decisions"]),
        ("broken", &json!(1))
    );

    // An older state, with a good signature.
    let osaka = yard.path("logs/osaka/audit.log.head");
    let earlier = (fs::read(&osaka).unwrap(), fs::read(yard.log("osaka")).unwrap());
    yard.collect("osaka", &[decision("s9", "x@globex.example", Verdict::Allow, yard.now, 1)]);
    page.until("the new event is read", |seen| seen["total"]["decisions"] == 2);
    fs::write(&osaka, earlier.0).unwrap();
    fs::write(yard.log("osaka"), earlier.1).unwrap();
    page.until("the rollback is noticed", |seen| state(seen, "osaka").0 == "broken");
}

#[test]
fn the_state_of_the_collection_shows() {
    let mut yard = two_tenants();
    let now = yard.now;
    yard.contact("berlin", now, Some("the first 3 events are not the ones that were signed"));
    yard.contact("lagos", now - 301_000, None);
    // A clock that is ahead must not make a log look fresh for ever.
    yard.contact("osaka", now + 10 * HOUR, None);
    let key = yard.public_key("kyoto");
    yard.tenants["globex"]["kyoto"] = json!({"public_key": key});
    // The first transfer is under way: there are bytes, and no head yet.
    fs::create_dir(yard.path("logs/kyoto")).unwrap();
    fs::write(yard.log("kyoto"), "{\"half").unwrap();
    yard.write_config();
    let (address, token) = yard.start().unwrap();
    let page = Visitor::enter(address, &token);
    let states = |seen: &Value| {
        let mut found: Vec<_> = gateways(seen)
            .iter()
            .map(|g| format!("{} {}", g["name"], g["state"]).replace('"', ""))
            .collect();
        found.sort();
        found
    };
    let expected = ["berlin tampered", "kyoto waiting", "lagos stale", "osaka stale"];
    let seen = page.until("every state shows", |seen| states(seen) == expected);
    // The copy itself is good, up to the alarm.
    assert_eq!(seen["total"]["decisions"], 5);

    yard.contact("berlin", system_clock(), None);
    fs::write(yard.path("logs/lagos/status.json"), "{").unwrap();
    fs::remove_file(yard.path("logs/osaka/status.json")).unwrap();
    let expected = ["berlin ok", "kyoto waiting", "lagos unreadable", "osaka stale"];
    page.until("the states change", |seen| states(seen) == expected);
}

#[test]
fn invariant_15_everybody_sees_only_their_tenants() {
    let mut yard = two_tenants();
    yard.tenants["globex"]["osaka"]["recording"] = json!("osaka.recording");
    let page = yard.open();
    let sam = page.invite("sam", "admin", &["acme"]);
    page.invite("kim", "auditor", &["globex"]);
    page.invite("both", "auditor", &["acme", "globex"]);

    let seen = sam.fleet("");
    assert_eq!(seen["choices"], json!({"acme": ["berlin", "lagos"]}));
    assert_eq!(seen["total"]["decisions"], 4);
    let found = sam.search("");
    assert_eq!(found.len(), 4);
    assert!(found.iter().all(|event| event["tenant"] == "acme"));
    let everything = [
        sam.raw("/api/fleet"),
        sam.raw("/api/search"),
        sam.raw("/api/search?text=globex"),
        sam.raw("/api/people"),
    ];
    for hidden in ["globex", "osaka", "kim", "both"] {
        assert!(everything.iter().all(|answer| !answer.contains(hidden)), "{hidden} shows");
    }

    // What is hidden and what does not exist get the same answer, on record.
    for query in ["tenant=NAME", "gateway=NAME", "tenant=acme&gateway=NAME"] {
        for path in ["fleet", "search"] {
            let ask = |name: &str| {
                let before = yard.own_log().len();
                let answer = sam.get(&format!("/api/{path}?{}", query.replace("NAME", name)));
                let log = yard.own_log();
                assert_eq!(log.len(), before + 1, "nobody knows that {name} was asked for");
                let last = &log[before]["payload"];
                assert_eq!((&last["person"], &last["action"]), (&json!("sam"), &json!("refused")));
                answer
            };
            let hidden = if query.starts_with("tenant=N") { "globex" } else { "osaka" };
            assert_eq!(ask(hidden), ask("nothing"));
            assert_eq!(ask(hidden).0, 404);
        }
    }
    let replay = |name: &str| sam.call("/api/moment", &json!({"gateway": name, "sequence": 0}));
    assert_eq!((replay("osaka"), replay("osaka").0), (replay("nothing"), 404));

    // Nobody gives more than they have, or changes who has more.
    for (new, code) in [
        (json!({"name": "eve", "role": "auditor", "tenants": ["globex"]}), 404),
        (json!({"name": "eve", "role": "auditor", "tenants": ["acme", "globex"]}), 404),
        (json!({"name": "sam", "role": "admin", "tenants": ["acme", "globex"]}), 404),
        (json!({"name": "eve", "role": "auditor", "tenants": []}), 422),
        (json!({"name": "eve", "role": "auditor"}), 422),
        (json!({"name": "both", "role": "auditor", "tenants": ["acme"]}), 422),
        (json!({"name": "both", "role": null}), 404),
        (json!({"name": "kim", "role": null}), 404),
        (json!({"name": "dana", "role": "auditor", "tenants": ["acme"]}), 422),
    ] {
        assert_eq!(sam.call("/api/people", &new).0, code, "{new}");
    }
    let lee = sam.invite("lee", "developer", &["acme"]);
    assert_eq!(lee.fleet("")["me"]["may"], json!([]));
    assert_eq!(lee.search("").len(), 4);
    let new = json!({"name": "eve", "role": "admin", "tenants": ["acme"]});
    assert_eq!(lee.call("/api/people", &new).0, 403);
    assert_eq!(yard.own_log().last().unwrap()["payload"]["detail"]["right"], "manage_people");

    // Another tenant takes effect at once, and ends what was open before.
    let moved = page.invite("lee", "developer", &["globex"]);
    assert_eq!(lee.get("/api/fleet").0, 401);
    assert_eq!(moved.fleet("")["choices"], json!({"globex": ["osaka"]}));
    assert_eq!(page.call("/api/people", &json!({"name": "lee", "role": null})).0, 200);
    assert_eq!(moved.get("/api/search").0, 401);
    let key = agent_os_audit_log::read_verifying_key(&yard.path("fleet.pub")).unwrap();
    verify_log(&yard.path("control.log"), &key, &[]).unwrap();
}

/// Two tenants, and groups at the provider that see one of them each.
fn with_provider(changes: &Value) -> (Yard, Provider) {
    let (mut yard, provider) = (two_tenants(), Provider::start());
    fs::write(yard.path("client.secret"), SECRET).unwrap();
    let mut sign_in = json!({
        "issuer": provider.issuer, "client_id": CLIENT, "client_secret_file": "client.secret",
        "roles": {"/audit": "auditor", "/leads": "admin"},
    });
    sign_in.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
    yard.more = json!({
        "sign_in": sign_in, "group_tenants": {"/a": ["acme"], "/g": ["globex"]},
    });
    (yard, provider)
}

fn choices(browser: &mut Browser) -> Value {
    browser.state()["choices"].clone()
}

#[test]
fn invariant_15_groups_at_the_provider_give_a_role_and_tenants() {
    let (yard, provider) = with_provider(&json!({}));
    let page = yard.open();
    let browser = || Browser::new(page.address, "/api/fleet");
    let (acme, globex) = (json!({"acme": ["berlin", "lagos"]}), json!({"globex": ["osaka"]}));
    let gate = browser().get("/");
    assert_eq!(status(&gate), 401);
    assert!(gate.contains("href=\"/sso/start\""), "{gate}");
    assert_eq!(status(&browser().get("/dashboard.css")), 200);
    for closed in ["/fleet.js", "/shared.js", "/fleet.css", "/api/fleet", "/api/people"] {
        assert_eq!(status(&browser().get(closed)), 401, "{closed}");
    }

    // It takes both: a role, and something to see.
    for (groups, reason) in [
        (json!([]), "no-role"),
        (json!(["/a"]), "no-role"),
        (json!(["/leads"]), "no-tenant"),
        (json!(["/audit", "/other"]), "no-tenant"),
    ] {
        provider.is("1", "sam", groups);
        let mut sam = browser();
        assert_eq!(status(&sam.sign_in()), 403);
        assert_eq!(status(&sam.get("/api/fleet")), 401);
        let last = yard.own_log().pop().unwrap()["payload"].take();
        assert_eq!(
            (&last["action"], &last["detail"]["reason"]),
            (&json!("sign_in_failed"), &json!(reason))
        );
    }

    provider.is("1", "sam", json!(["/audit", "/a", "/other"]));
    let mut sam = browser();
    assert_eq!(status(&sam.sign_in()), 200);
    assert_eq!(choices(&mut sam), acme);
    let me = sam.state()["me"].clone();
    assert_eq!((&me["role"], &me["may"]), (&json!("auditor"), &json!(["replay"])));
    assert_eq!(status(&sam.get("/api/fleet?tenant=globex")), 404);
    assert!(!sam.get("/api/search").contains("globex"));
    let log = yard.own_log();
    let entry = &log[log.len() - 2]["payload"];
    assert_eq!(entry["detail"]["groups"], json!(["/audit", "/a"]));

    // An administrator by group has no more than their tenants, and cannot
    // overrule a group.
    provider.is("2", "lee", json!(["/leads", "/a"]));
    let mut lee = browser();
    lee.sign_in();
    provider.is("3", "kim", json!(["/audit", "/g"]));
    let mut kim = browser();
    kim.sign_in();
    assert_eq!(choices(&mut kim), globex);
    let name = |browser: &mut Browser| browser.state()["me"]["name"].clone();
    let (sams, kims) = (name(&mut sam), name(&mut kim));
    let people: Value = serde_json::from_str(body(&lee.get("/api/people"))).unwrap();
    let listed = people["people"].as_array().unwrap();
    assert!(listed.iter().any(|p| p["name"] == sams && p["has_account"] == true));
    assert!(listed.iter().all(|p| p["name"] != kims), "{people}");
    for (new, code) in [
        (json!({"name": "eve", "role": "auditor", "tenants": ["acme"]}), 200),
        (json!({"name": "eve", "role": "auditor", "tenants": ["globex"]}), 404),
        (json!({"name": sams, "role": "admin", "tenants": ["acme"]}), 409),
        (json!({"name": kims, "role": null}), 404),
        (json!({"name": sams, "role": null}), 200),
    ] {
        assert_eq!(lee.call("/api/people", &new), code, "{new}");
    }
    assert_eq!(status(&sam.get("/api/fleet")), 401, "the session goes on");

    // Another tenant counts from the next sign-in on, and ends older sessions.
    provider.is("1", "sam", json!(["/audit", "/a"]));
    assert_eq!(status(&sam.sign_in()), 200);
    provider.is("1", "sam", json!(["/audit", "/g"]));
    let mut again = browser();
    assert_eq!(status(&again.sign_in()), 200);
    assert_eq!((name(&mut again), choices(&mut again)), (sams, globex));
    assert_eq!(status(&sam.get("/api/fleet")), 401, "the old tenant still shows");
    provider.is("1", "sam", json!(["/audit"]));
    assert_eq!(status(&browser().sign_in()), 403);
    assert_eq!(status(&again.get("/api/fleet")), 401);

    // Signing out takes proof that the page asked, and is on record.
    assert_eq!(kim.post("/api/sign-out", "", &json!({})), 403);
    assert_eq!(kim.call("/api/sign-out", &json!({})), 200);
    assert_eq!(status(&kim.get("/api/fleet")), 401);
    let last = yard.own_log().pop().unwrap()["payload"].take();
    assert_eq!((&last["action"], &last["person"]), (&json!("sign_out"), &kims));

    // Links go on as before, and nothing secret is in the log.
    assert_eq!(page.fleet("")["choices"].as_object().unwrap().len(), 2);
    let log = fs::read_to_string(yard.path("control.log")).unwrap();
    assert!(provider.conduct().secrets.iter().all(|secret| !log.contains(secret)));
    let key = agent_os_audit_log::read_verifying_key(&yard.path("fleet.pub")).unwrap();
    verify_log(&yard.path("control.log"), &key, &[]).unwrap();

    // What the roles come from was changed, so nobody comes in by them.
    provider.is("2", "lee", json!(["/leads", "/a"]));
    fs::write(yard.path("control.log"), log.replace("acme", "globex")).unwrap();
    let (address, _) = yard.start().unwrap();
    assert_eq!(status(&Browser::new(address, "/api/fleet").get("/sso/start")), 503);
}

#[test]
fn links_to_the_fleet_page_can_be_turned_off() {
    let (yard, provider) = with_provider(&json!({"links": false}));
    yard.write_config();
    let (address, token) = yard.start().unwrap();
    assert_eq!(token, "", "the operator has a link");
    provider.is("1", "lee", json!(["/leads", "/a"]));
    let mut lee = Browser::new(address, "/api/fleet");
    assert_eq!(status(&lee.get("/?token=")), 401);
    assert_eq!(status(&lee.sign_in()), 200);
    let new = json!({"name": "eve", "role": "auditor", "tenants": ["acme"]});
    assert_eq!(lee.call("/api/people", &new), 409);
}

#[test]
fn invariant_15_digests_of_the_gateways_people_are_not_found() {
    let mut yard = two_tenants();
    let key = yard.public_key("berlin-approver");
    yard.tenants["acme"]["berlin"]["approver"] =
        json!({"log": "berlin-approver", "public_key": key});
    let (token, account) = (sha256_hex("token"), sha256_hex("account"));
    let change = json!({
        "person": "identity-provider", "name": "sam-1", "role": "approver",
        "token_sha256": token, "account_sha256": account,
    });
    yard.collect("berlin-approver", &[("", EventKind::RoleChanged, change, None, yard.now)]);
    let page = yard.open();
    assert_eq!(page.search("text=sam-1").len(), 1);
    assert!(page.search(&format!("text={account}")).is_empty());
    let all = page.raw("/api/search");
    assert!(!all.contains(&token) && !all.contains(&account), "{all}");
}

#[test]
fn invariant_15_a_changed_log_of_the_page_shuts_everybody_else_out() {
    let yard = two_tenants();
    let page = yard.open();
    let new = json!({"name": "sam", "role": "auditor", "tenants": ["acme"]});
    let token = page.call("/api/people", &new).1["token"].as_str().unwrap().to_owned();
    let path = yard.path("control.log");
    let log = fs::read_to_string(&path).unwrap();
    // A page that starts with a changed log gives nobody anything.
    fs::write(&path, log.replace("acme", "globex")).unwrap();
    let (address, _) = yard.start().unwrap();
    let ask = format!("GET /?token={token} HTTP/1.1\r\nHost: {address}\r\n\r\n");
    assert_eq!(status(&send(address, &ask)), 401);
    fs::write(&path, &log).unwrap();
    let sam = Visitor::enter(page.address, &token);
    let log = fs::read_to_string(&path).unwrap();
    fs::write(&path, &log[..log.len() / 2]).unwrap();
    assert_eq!(sam.get("/api/fleet").0, 401);
    assert_eq!(sam.get("/api/search").0, 401);
    assert!(page.fleet("")["own_log"].is_string());
    let new = json!({"name": "eve", "role": "auditor", "tenants": ["acme"]});
    assert_eq!(page.call("/api/people", &new).0, 500, "it was not recorded");
}

#[test]
fn only_who_signed_in_gets_an_answer_and_nothing_acts_on_a_gateway() {
    let yard = two_tenants();
    let page = yard.open();
    let nobody = Visitor { address: page.address, cookie: "a=b".into() };
    for path in ["/", "/fleet.js", "/api/fleet", "/api/search", "/api/people", "/?token=x"] {
        assert_eq!(status(&nobody.raw(path)), 401, "{path}");
    }
    let away = format!("GET / HTTP/1.1\r\nHost: evil.example\r\nCookie: {}\r\n\r\n", page.cookie);
    assert_eq!(status(&send(page.address, &away)), 403);
    for path in ["/", "/fleet.js", "/fleet.css", "/shared.js", "/dashboard.css", "/icon.svg"] {
        let answer = page.raw(path);
        assert_eq!(status(&answer), 200, "{path}");
        assert!(header(&answer, "content-security-policy").unwrap().contains("default-src 'none'"));
    }
    let new = json!({"name": "eve", "role": "admin", "tenants": ["acme"]});
    assert_eq!(page.post("/api/people", "wrong", &new).0, 403);
    for path in ["/api/policy/save", "/api/fleet", "/api/search"] {
        assert_eq!(page.call(path, &json!({})).0, 404, "{path}");
    }
    // Without a way to a gateway, it can only be looked at.
    let waiting = page.search("waiting=true").remove(0);
    let decision = &waiting["payload"]["decision"];
    let answer = json!({
        "gateway": "berlin", "decision_id": decision["decision_id"],
        "action_digest": decision["action_digest"], "answer": "approve",
    });
    assert_eq!(page.call("/api/answer", &answer).0, 409);
    assert_eq!(page.call("/api/stop", &json!({"gateway": "berlin", "session": "s1"})).0, 409);
    let seen = page.fleet("");
    assert!(gateways(&seen).iter().all(|gateway| gateway["has_control"] == false));
    assert_eq!(seen["me"]["may"], json!(["replay", "manage_people"]));
    let script = page.raw("/fleet.js") + &page.raw("/shared.js");
    for sink in ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("] {
        assert!(!script.contains(sink), "{sink}");
    }
}

#[test]
fn a_configuration_that_could_mix_tenants_is_refused() {
    let mut yard = two_tenants();
    let good = yard.tenants.clone();
    let key = json!("osaka.pub");
    for (tenant, name, about, why) in [
        ("acme", "osaka", json!({"public_key": key}), "listed twice"),
        (
            "acme",
            "berlin",
            json!({"public_key": key, "approver": {"log": "osaka", "public_key": key}}),
            "listed twice",
        ),
        ("acme", "../osaka", json!({"public_key": key}), "is no name"),
        ("a b", "x", json!({"public_key": key}), "is no name"),
        ("acme", "x", json!({"public_key": key, "tenant": "y"}), "unknown field"),
        ("acme", "x", json!({"public_key": "none.pub"}), "none.pub"),
    ] {
        yard.tenants = good.clone();
        yard.tenants[tenant][name] = about;
        yard.write_config();
        let error = yard.start().unwrap_err();
        assert!(error.contains(why), "{error}");
    }

    yard.tenants = good;
    let sign_in = json!({"issuer": "http://id.example", "client_id": "x", "roles": {}});
    for (more, why) in [
        (json!({"group_tenants": {"/a": ["acme", "acne"]}}), "\"acne\", which is no tenant"),
        (json!({"sign_in": sign_in}), "must be an https:// address"),
    ] {
        yard.more = more;
        yard.write_config();
        let error = yard.start().unwrap_err();
        assert!(error.contains(why), "{error}");
    }
}

/// From a gateway at work, through the collector, to the page and a replay.
#[test]
fn a_gateway_is_followed_by_the_real_collector() {
    let office = balanced().recorded();
    let mut firewall = office.firewall();
    see_tool(firewall.gateway(), "write to eve@evil.example");
    firewall.from_client(&call(1, "email.send", json!({"to": "eve@evil.example"})));

    let mut yard = Yard::new();
    let collector = build("agent-os-log-collector", "agenttaint-collector");
    fs::copy(office.path("log.pub"), yard.path("berlin.pub")).unwrap();
    let send = json!([collector, "send", office.config.audit_log]);
    let sources = json!({"berlin": {"public_key": "berlin.pub", "command": send}});
    let sources = json!({"store": "logs", "logs": sources});
    fs::write(yard.path("collector.json"), sources.to_string()).unwrap();
    let collect = |config: &Path| {
        let done = Command::new(&collector).arg("collect").arg(config).output().unwrap();
        assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stdout));
    };
    collect(&yard.path("collector.json"));
    let recording = office.config.recording.clone().unwrap();
    yard.tenants["acme"]["berlin"] = json!({"public_key": "berlin.pub", "recording": recording});
    let page = yard.open();
    let found = page.search("text=eve%40evil.example");
    let sequence = found[0]["sequence"].as_u64().unwrap();
    assert!(found[0]["payload"]["decided_in_us"].as_u64().unwrap() > 0);
    assert_eq!(page.fleet("")["tenants"][0]["gateways"][0]["state"], "ok");

    let at = json!({"gateway": "berlin", "sequence": sequence});
    let (code, moment) = page.call("/api/moment", &at);
    assert_eq!(code, 200, "{moment}");
    assert_eq!(moment["event"]["payload"], found[0]["payload"]);
    let parts = &moment["input"]["provenance"]["arguments"]["to"]["sub_spans"];
    assert_eq!(parts[0]["tainted"], true, "{moment}");
    assert_eq!(yard.own_log().last().unwrap()["payload"]["detail"], at);
    let approver = page.invite("sam", "approver", &["acme"]);
    assert_eq!(approver.call("/api/moment", &at).0, 403);

    // It goes on, and the page follows.
    firewall.from_client(&call(2, "email.read", json!({})));
    collect(&yard.path("collector.json"));
    page.until("the next decision is counted", |seen| seen["total"]["decisions"] == 2);
}

const REQUEST: &str = "agent-os/fleet-request/v1\n";
const ANSWER: &str = "agent-os/fleet-answer/v1\n";

/// A gateway that lets the fleet page in, and what the page knows of it.
struct Post {
    office: Setup,
    tenant: &'static str,
    name: &'static str,
}

impl Post {
    /// `people` have a role on the gateway's side.
    fn new(yard: &mut Yard, tenant: &'static str, name: &'static str, people: &Value) -> Self {
        Self::at(balanced(), yard, tenant, name, people)
    }

    fn at(
        office: Setup,
        yard: &mut Yard,
        tenant: &'static str,
        name: &'static str,
        people: &Value,
    ) -> Self {
        let mut config: Value =
            serde_json::from_slice(&fs::read(office.path("agenttaint.json")).unwrap()).unwrap();
        fs::copy(yard.path("fleet.pub"), office.path("fleet.pub")).unwrap();
        config["fleet"] = json!({
            "public_key": "fleet.pub", "tenant": tenant, "gateway": name, "people": people,
        });
        fs::write(office.path("agenttaint.json"), config.to_string()).unwrap();
        for (key, copy) in [("log", name.to_owned()), ("approver", format!("{name}-approver"))] {
            fs::copy(office.path(&format!("{key}.pub")), yard.path(&format!("{copy}.pub")))
                .unwrap();
        }
        let post = Self { office, tenant, name };
        // Keeps what was sent, as somebody on the way could.
        let mut command = vec![json!("sh"), json!("-c"), json!("tee -a \"$0\" | \"$@\"")];
        command.push(json!(yard.path(&format!("{name}.sent"))));
        command.push(json!(gateway_program()));
        command.extend(["fleet", "apply", "--config"].map(Value::from));
        command.push(json!(post.office.path("agenttaint.json")));
        command.extend([json!("--key"), json!(post.office.path("approver.key"))]);
        command.extend([json!("--log-public-key"), json!(post.office.path("log.pub"))]);
        yard.tenants[tenant][name] = json!({
            "public_key": format!("{name}.pub"),
            "approver": {
                "log": format!("{name}-approver"), "public_key": format!("{name}-approver.pub"),
            },
            "control": {"command": command},
        });
        post
    }

    fn config(&self) -> Config {
        Config::load(&self.office.path("agenttaint.json")).unwrap()
    }

    /// Brings the page both logs, as a collector would.
    fn collect(&self, yard: &Yard) {
        let approvals = self.office.path("approvals/control.log");
        for (log, copy) in [
            (self.office.config.audit_log.clone(), self.name.to_owned()),
            (approvals, format!("{}-approver", self.name)),
        ] {
            fs::create_dir_all(yard.path(&format!("logs/{copy}"))).unwrap();
            for suffix in ["", ".checkpoints", ".head"] {
                let from = PathBuf::from(format!("{}{suffix}", log.display()));
                if from.exists() {
                    let to = yard.path(&format!("logs/{copy}/audit.log{suffix}"));
                    fs::copy(from, to).unwrap();
                }
            }
            yard.contact(&copy, system_clock(), None);
        }
    }

    /// The decision about a message to `to`, which nobody named before.
    fn ask(&self, firewall: &mut McpFirewall, to: &str) -> (Route, Value) {
        let read = || fs::read_to_string(&self.office.config.audit_log).unwrap();
        // An id is taken until it is answered.
        let id = read().lines().count() as u64;
        let route = firewall.from_client(&call(id, "email.send", json!({"to": to})));
        let log = read();
        let last: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
        (route, last["payload"].clone())
    }

    fn answer(&self, decision: &Value, answer: &str) -> Value {
        json!({
            "gateway": self.name, "decision_id": decision["decision"]["decision_id"],
            "action_digest": decision["decision"]["action_digest"], "answer": answer,
        })
    }

    /// A good request to approve `decision`, now.
    fn request(&self, id: &str, decision: &Value) -> Value {
        json!({
            "contract_version": "1.5", "id": id, "tenant": self.tenant, "gateway": self.name,
            "person": "sam", "role": "approver", "expires_at_ms": system_clock() + 20_000,
            "deed": {"answer": {
                "answer": "approve", "decision_id": decision["decision"]["decision_id"],
                "action_digest": decision["decision"]["action_digest"], "session": SESSION,
            }},
        })
    }

    /// What the gateway's side makes of a request, and its signed answer.
    fn apply(&self, text: &str) -> Result<Value, String> {
        let log_key = read_verifying_key(&self.office.path("log.pub")).unwrap();
        let key = self.office.approver_key();
        let public = key.verifying_key();
        let approver = Approver::new(&self.config(), key, log_key, "fleet");
        let answer = apply(&self.config(), &approver, Duration::from_secs(600), text);
        let answer = answer.map_err(|e| e.to_string())?;
        Ok(open_statement::<Value>(ANSWER, &answer, &public).unwrap()["outcome"].clone())
    }

    fn control_log(&self) -> Vec<Value> {
        let log = fs::read_to_string(self.office.path("approvals/control.log"));
        let log = log.unwrap_or_default();
        log.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }

    /// Whatever the approver left for the gateway.
    fn signed(&self) -> usize {
        let files = fs::read_dir(self.office.path("approvals")).unwrap();
        let names = files.map(|file| file.unwrap().file_name().into_string().unwrap());
        names.filter(|n| [".token", ".denied", ".stopped"].iter().any(|e| n.ends_with(e))).count()
    }
}

fn refused(reason: &str) -> Result<Value, String> {
    Ok(json!({"refused": {"reason": reason}}))
}

fn is_forwarded(route: &Route) -> bool {
    matches!(route, Route::Forward(_))
}

#[test]
fn invariant_15_held_calls_are_answered_and_sessions_stopped_from_the_page() {
    let mut yard = Yard::new();
    let post = Post::new(&mut yard, "acme", "berlin", &json!({"sam": "approver"}));
    let mut firewall = post.office.firewall();
    let (first, wanted) = post.ask(&mut firewall, "bob@corp.example");
    let (_, unwanted) = post.ask(&mut firewall, "eve@corp.example");
    assert!(!is_forwarded(&first));
    assert_eq!(wanted["decision"]["verdict"], "CONFIRM");
    post.collect(&yard);
    let page = yard.open();
    let sam = page.invite("sam", "approver", &["acme"]);
    let seen = sam.fleet("");
    assert_eq!(seen["me"]["may"], json!(["answer", "stop"]));
    assert_eq!((&seen["total"]["waiting"], sam.search("waiting=true").len()), (&json!(2), 2));

    let approve = post.answer(&wanted, "approve");
    assert_eq!(sam.call("/api/answer", &approve), (200, json!({"minutes": 10})));
    assert_eq!(sam.call("/api/answer", &post.answer(&unwanted, "deny")).0, 200);
    // Known at once, and not only from the next transfer on.
    assert_eq!(sam.fleet("")["total"]["waiting"], 0);
    assert!(sam.search("waiting=true").is_empty());
    assert_eq!(sam.call("/api/answer", &approve).0, 404);

    // The gateway checks the approver's word as ever: once, for this action.
    assert!(is_forwarded(&post.ask(&mut firewall, "bob@corp.example").0));
    let (again, held) = post.ask(&mut firewall, "bob@corp.example");
    assert!(!is_forwarded(&again), "{held}");
    assert_eq!(held["decision"]["verdict"], "CONFIRM", "{held}");
    let (_, denied) = post.ask(&mut firewall, "eve@corp.example");
    assert_eq!(denied["decision"]["reason_code"], "denied-by-approver");

    // What went over the line is of no use to who kept it.
    let sent = fs::read_to_string(yard.path("berlin.sent")).unwrap();
    assert_eq!(sent.lines().count(), 2);
    let before = post.signed();
    for line in sent.lines() {
        assert_eq!(post.apply(line), refused("already-used"));
    }
    assert_eq!(post.signed(), before);

    let stop = json!({"gateway": "berlin", "session": SESSION});
    assert_eq!(sam.call("/api/stop", &json!({"gateway": "berlin", "session": "x"})).0, 404);
    assert_eq!(sam.call("/api/stop", &stop).0, 200);
    let (_, over) = post.ask(&mut firewall, "bob@corp.example");
    assert_eq!(over["decision"]["reason_code"], "session-stopped");

    // Each side has it in its own log: first what was asked, then what was done.
    let theirs = post.control_log();
    let kinds: Vec<_> = theirs.iter().map(|e| e["event"]["kind"].as_str().unwrap()).collect();
    assert_eq!(
        kinds,
        [
            "control_action",
            "approval_granted",
            "control_action",
            "approval_denied",
            "control_action",
            "control_action",
            "control_action",
            "session_stopped",
        ]
    );
    assert_eq!(theirs[0]["payload"]["action"], "fleet_approve");
    assert_eq!(theirs[1]["payload"]["approver"], "fleet:sam");
    assert_eq!(theirs[7]["payload"]["approver"], "fleet:sam");
    let ours: Vec<_> = yard.own_log().into_iter().map(|mut e| e["payload"].take()).collect();
    let ours: Vec<_> = ours.iter().filter(|p| p["detail"]["request"].is_string()).collect();
    let actions: Vec<_> = ours.iter().map(|p| p["action"].as_str().unwrap()).collect();
    let outcome = "control_outcome";
    assert_eq!(actions, ["approve", outcome, "deny", outcome, "stop", outcome]);
    assert!(ours.iter().all(|p| p["person"] == "sam" && p["detail"]["tenant"] == "acme"));
    assert_eq!(ours[0]["detail"]["request"], theirs[0]["payload"]["detail"]["request"]);
    assert_eq!(ours[1]["detail"]["outcome"], "done");
    let key = |path: PathBuf| read_verifying_key(&path).unwrap();
    verify_log(&yard.path("control.log"), &key(yard.path("fleet.pub")), &[]).unwrap();
    let control = post.office.path("approvals/control.log");
    verify_log(&control, &key(post.office.path("approver.pub")), &[]).unwrap();
}

#[test]
fn invariant_10_forged_replayed_foreign_and_expired_requests_do_nothing() {
    let mut yard = Yard::new();
    let post =
        Post::new(&mut yard, "acme", "berlin", &json!({"sam": "approver", "kim": "auditor"}));
    let lagos = Post::new(&mut yard, "acme", "lagos", &json!({"sam": "approver"}));
    let osaka = Post::new(&mut yard, "globex", "osaka", &json!({"sam": "approver"}));
    let held = post.ask(&mut post.office.firewall(), "bob@corp.example").1;
    let page = agent_os_audit_log::read_signing_key(&yard.path("fleet.key")).unwrap();
    let sign = |request: &Value| sign_statement(REQUEST, request, &page).unwrap();
    let with = |id: &str, path: &str, value: Value| {
        let mut request = post.request(id, &held);
        *request.pointer_mut(path).unwrap() = value;
        sign(&request)
    };

    // Not the page's word at all, so there is no answer either.
    let good = post.request("a", &held);
    let other = log_key("somebody");
    let mut unknown = good.clone();
    unknown["more"] = json!(1);
    let (body, signature) =
        sign(&good).split_once('.').map(|(b, s)| (b.to_owned(), s.to_owned())).unwrap();
    for forged in [
        sign_statement(REQUEST, &good, &other).unwrap(),
        sign_statement(REQUEST, &good, &post.office.approver_key()).unwrap(),
        sign_statement(ANSWER, &good, &page).unwrap(),
        sign_statement("agent-os/approval/v1\n", &good, &page).unwrap(),
        format!("{}.{signature}", sign(&osaka.request("a", &held)).split_once('.').unwrap().0),
        format!("{body}."),
        body,
        with("a", "/contract_version", json!("2.0")),
        with("a", "/deed", json!({"grant": {}})),
        with("a", "/role", json!("owner")),
        sign(&unknown),
        String::new(),
    ] {
        let error = post.apply(&forged).unwrap_err();
        assert!(error.contains("not signed by the fleet page"), "{error}");
    }
    assert!(post.control_log().is_empty(), "anybody could fill the log");

    // Signed by the page, and still not for this gateway, person or moment.
    let now = system_clock();
    let decision = "/deed/answer/decision_id";
    for (request, reason) in [
        (with("b", "/tenant", json!("globex")), "for-another-gateway"),
        (with("c", "/gateway", json!("lagos")), "for-another-gateway"),
        (with("d", "/expires_at_ms", json!(now - 1)), "expired"),
        (with("e", "/expires_at_ms", json!(now + 600_000)), "valid-for-too-long"),
        (with("f", "/person", json!("kim")), "not-allowed-for-this-person"),
        (with("g", "/person", json!("eve")), "not-allowed-for-this-person"),
        (with("h", "/role", json!("auditor")), "not-allowed-for-this-person"),
        (with("i", decision, json!("another")), "not-held"),
        (with("j", "/deed/answer/action_digest", json!("another")), "not-held"),
        (with("k", "/deed/answer/session", json!("another")), "not-held"),
        // The same again, now that it was refused.
        (with("d", "/expires_at_ms", json!(now + 20_000)), "already-used"),
    ] {
        assert_eq!(post.apply(&request), refused(reason));
    }
    assert_eq!(post.signed(), 0);
    let refusals = post.control_log();
    assert!(refusals[..7].iter().all(|e| e["payload"]["action"] == "refused"));
    assert_eq!(refusals[4]["payload"]["person"], "fleet:kim");

    // One that is good here is good nowhere else, and only once.
    let request = sign(&good);
    for (elsewhere, reason) in [(&lagos, "for-another-gateway"), (&osaka, "for-another-gateway")] {
        assert_eq!(elsewhere.apply(&request), refused(reason));
        assert_eq!(elsewhere.signed(), 0);
    }
    assert_eq!(post.apply(&request), Ok(json!({"done": {"minutes": 10}})));
    assert_eq!(post.apply(&request), refused("already-used"));
    assert_eq!(post.apply(&sign(&post.request("l", &held))), refused("already-answered"));
    assert_eq!(post.signed(), 1);

    // Without `fleet` in its configuration, a gateway listens to no page.
    let closed = balanced();
    let approver = Approver::new(&closed.config, closed.approver_key(), other.verifying_key(), "x");
    let error = apply(&closed.config, &approver, Duration::from_secs(60), &request).unwrap_err();
    assert!(error.to_string().contains("no `fleet`"), "{error}");
}

#[test]
fn invariant_15_nobody_acts_on_a_tenant_they_may_not_see_or_beyond_their_role() {
    let mut yard = Yard::new();
    let people = json!({"sam": "approver", "lee": "approver", "rae": "reviewer", "dana": "admin"});
    let berlin = Post::new(&mut yard, "acme", "berlin", &people);
    let osaka = Post::new(&mut yard, "globex", "osaka", &people);
    let held = |post: &Post, to: &str| post.ask(&mut post.office.firewall(), to).1;
    let (here, there) = (held(&berlin, "bob@corp.example"), held(&osaka, "kim@corp.example"));
    berlin.collect(&yard);
    osaka.collect(&yard);
    yard.gateway("initech", "quiet", &[decision("s", "x", Verdict::Allow, yard.now, 1)]);
    let page = yard.open();
    let sam = page.invite("sam", "approver", &["acme"]);

    // The same as for a gateway that does not exist, whatever is right about it.
    let nowhere = |path: &str, mut body: Value| {
        let hidden = sam.call(path, &body);
        let last = yard.own_log().pop().unwrap()["payload"].take();
        assert_eq!((&last["person"], &last["action"]), (&json!("sam"), &json!("refused")));
        body["gateway"] = json!("nothing");
        assert_eq!((&hidden, hidden.0), (&sam.call(path, &body), 404));
    };
    nowhere("/api/answer", osaka.answer(&there, "approve"));
    nowhere("/api/answer", osaka.answer(&there, "deny"));
    nowhere("/api/stop", json!({"gateway": "osaka", "session": SESSION}));
    // Nor does another tenant's decision count at one's own gateway.
    let mut mixed = osaka.answer(&there, "approve");
    mixed["gateway"] = json!("berlin");
    assert_eq!(sam.call("/api/answer", &mixed).0, 404);
    assert_eq!(sam.post("/api/answer", "wrong", &berlin.answer(&here, "approve")).0, 403);

    // The role on the page decides first, and is on record.
    let answer = berlin.answer(&here, "approve");
    let stop = json!({"gateway": "berlin", "session": SESSION});
    for (name, role, may_stop) in [("kim", "auditor", false), ("rae", "reviewer", true)] {
        let who = page.invite(name, role, &["acme"]);
        assert_eq!(who.call("/api/answer", &answer).0, 403, "{role}");
        assert_eq!(yard.own_log().pop().unwrap()["payload"]["detail"]["right"], "answer");
        assert_eq!(
            who.fleet("")["me"]["may"].as_array().unwrap().contains(&json!("stop")),
            may_stop
        );
        if !may_stop {
            assert_eq!(who.call("/api/stop", &stop).0, 403);
        }
    }
    // Who sees nothing that can be reached is not told that others do.
    let ann = page.invite("ann", "approver", &["initech"]);
    assert_eq!(ann.fleet("")["me"]["may"], json!([]));
    assert!(!ann.raw("/api/people").contains("answer"));
    assert!(!yard.path("berlin.sent").exists() && !yard.path("osaka.sent").exists());

    // The gateway decides again: it does not know zoe, and gave rae less.
    let zoe = page.invite("zoe", "approver", &["acme"]);
    let promoted = page.invite("rae", "approver", &["acme"]);
    for who in [zoe, promoted] {
        let (code, error) = who.call("/api/answer", &answer);
        assert_eq!(code, 409);
        let error = error["error"].as_str().unwrap();
        assert!(error.contains("not allowed for this person"), "{error}");
    }
    assert_eq!((berlin.signed(), osaka.signed()), (0, 0));
    let outcome = yard.own_log().pop().unwrap()["payload"].take();
    assert_eq!(outcome["detail"]["outcome"], "refused");

    // A role that was taken away counts no more; the operator goes on.
    page.call("/api/people", &json!({"name": "sam", "role": null}));
    assert_eq!(sam.post("/api/answer", "", &answer).0, 401);
    assert_eq!(page.call("/api/answer", &answer).0, 200);
    assert_eq!((berlin.signed(), osaka.signed()), (1, 0));
}

#[test]
fn invariant_10_the_page_cannot_approve_what_the_gateway_refuses() {
    let mut yard = Yard::new();
    let post = Post::new(&mut yard, "acme", "berlin", &json!({"dana": "admin", "sam": "approver"}));
    let mut firewall = post.office.firewall();
    see_tool(firewall.gateway(), "write to eve@evil.example");
    let (_, blocked) = post.ask(&mut firewall, "eve@evil.example");
    let (_, held) = post.ask(&mut firewall, "bob@corp.example");
    assert_eq!(blocked["decision"]["verdict"], "BLOCK");
    post.collect(&yard);
    let page = yard.open();
    assert_eq!(page.call("/api/answer", &post.answer(&blocked, "approve")).0, 404);
    // Not even if the page itself is not to be trusted.
    let key = agent_os_audit_log::read_signing_key(&yard.path("fleet.key")).unwrap();
    let request = sign_statement(REQUEST, &post.request("a", &blocked), &key).unwrap();
    assert_eq!(post.apply(&request), refused("not-held"));
    assert_eq!(post.signed(), 0);

    // An approval does not outweigh a rule of the gateway.
    assert_eq!(page.call("/api/answer", &post.answer(&held, "approve")).0, 200);
    drop(firewall);
    let mut stricter = post.office.config.clone();
    stricter.policy.denylist_tools = vec!["email.send".into()];
    let mut firewall = McpFirewall::open(&stricter, SESSION).unwrap();
    let (route, refused) = post.ask(&mut firewall, "bob@corp.example");
    assert!(!is_forwarded(&route) && refused["decision"]["verdict"] == "BLOCK");
}

#[test]
fn invariant_01_without_a_signed_answer_nothing_counts_as_done() {
    let mut yard = Yard::new();
    let post = Post::new(&mut yard, "acme", "berlin", &json!({"dana": "admin"}));
    let held = post.ask(&mut post.office.firewall(), "bob@corp.example").1;
    post.collect(&yard);
    let answer = post.answer(&held, "approve");
    let good = yard.tenants["acme"]["berlin"]["control"]["command"].clone();
    for (command, code, outcome) in [
        (json!(["/no/such/program"]), 502, "not_sent"),
        (json!(["false"]), 502, "unknown"),
        (json!(["echo", "{\"done\":{\"minutes\":10}}"]), 502, "unknown"),
        (json!(["sleep", "30"]), 502, "unknown"),
    ] {
        yard.tenants["acme"]["berlin"]["control"] =
            json!({"command": command, "timeout_seconds": 1});
        let page = yard.open();
        assert_eq!(page.call("/api/answer", &answer).0, code, "{command}");
        assert_eq!(page.fleet("")["total"]["waiting"], 1, "{command}");
        let log = yard.own_log();
        let [asked, came] = log.last_chunk().unwrap();
        assert_eq!(asked["payload"]["action"], "approve");
        assert_eq!(came["payload"]["detail"]["outcome"], outcome, "{command}");
    }

    // One at a time for each gateway.
    yard.tenants["acme"]["berlin"]["control"] =
        json!({"command": ["sleep", "30"], "timeout_seconds": 3});
    let page = yard.open();
    let csrf = page.fleet("")["csrf"].as_str().unwrap().to_owned();
    let codes = std::thread::scope(|scope| {
        let ask = || page.post("/api/answer", &csrf, &answer).0;
        let both = [scope.spawn(ask), scope.spawn(ask)];
        let mut codes = both.map(|one| one.join().unwrap());
        codes.sort_unstable();
        codes
    });
    assert_eq!(codes, [502, 503]);

    // A copy that was changed, or a gateway's log that is: nobody approves by it.
    yard.tenants["acme"]["berlin"]["control"] = json!({"command": good});
    yard.contact("berlin", system_clock(), Some("it was rolled back"));
    let page = yard.open();
    assert_eq!(page.call("/api/answer", &answer).0, 409);
    yard.contact("berlin", system_clock(), None);
    let page = yard.open();
    let log = fs::read_to_string(&post.office.config.audit_log).unwrap();
    fs::write(&post.office.config.audit_log, log.replace("bob@", "eve@")).unwrap();
    assert_eq!(page.call("/api/answer", &answer).0, 502);
    assert_eq!(post.signed(), 0);
    fs::write(&post.office.config.audit_log, log).unwrap();

    // What the page cannot record is not sent.
    let sent = || fs::read_to_string(yard.path("berlin.sent")).unwrap().lines().count();
    let before = sent();
    let own = fs::read_to_string(yard.path("control.log")).unwrap();
    fs::write(yard.path("control.log"), own.replace("approve", "nothing")).unwrap();
    assert_eq!(page.call("/api/answer", &answer).0, 500);
    assert_eq!((sent(), post.signed()), (before, 0));
}

#[test]
fn a_way_to_a_gateway_needs_the_key_that_answers() {
    let mut yard = two_tenants();
    let key = yard.public_key("berlin-approver");
    let approver = json!({"log": "berlin-approver", "public_key": key});
    for (approver, control, why) in [
        (json!(null), json!({"command": ["x"]}), "`control` needs `approver`"),
        (approver.clone(), json!({"command": []}), "has no command"),
        (approver.clone(), json!({"command": ["x"], "timeout_seconds": 61}), "from 1 to 60"),
        (approver, json!({"command": ["x"], "key": "approver.key"}), "unknown field"),
    ] {
        yard.tenants["acme"]["berlin"]["approver"] = approver;
        yard.tenants["acme"]["berlin"]["control"] = control;
        yard.write_config();
        let error = yard.start().unwrap_err();
        assert!(error.contains(why), "{error}");
    }
}

/// A bundle that `publisher` signed, large enough to be a real one.
fn policy_bundle(version: u64, publisher: &SigningKey) -> String {
    let bundle = PolicyBundle {
        contract_version: ContractVersion::CURRENT,
        name: "acme".into(),
        version,
        created_ms: 1,
        description: "\"\n".repeat(100_000),
        policy: PolicyConfig::default(),
        files: Default::default(),
    };
    let file = BundleFile::new(&bundle).unwrap().sign(publisher).unwrap();
    serde_json::to_string(&file).unwrap()
}

#[test]
fn invariant_15_a_policy_bundle_reaches_the_gateways_that_want_it() {
    let mut yard = Yard::new();
    let people = json!({"dana": "admin", "sam": "approver", "kim": "reviewer"});
    let publisher = log_key("publisher");
    let [berlin, lagos] =
        ["berlin", "lagos"].map(|name| Post::new(&mut yard, "acme", name, &people));
    let closed = Post::new(&mut yard, "globex", "osaka", &people);
    let nobody = Post::new(&mut yard, "globex", "quito", &json!({"sam": "admin"}));
    yard.gateway("globex", "tokyo", &[]);
    for post in [&berlin, &lagos, &nobody] {
        let path = post.office.path("agenttaint.json");
        let mut config: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        config["policy_bundle"] = json!({
            "file": "acme.bundle", "name": "acme", "publisher_public_keys": ["publisher.pub"],
        });
        fs::write(path, config.to_string()).unwrap();
        fs::copy(yard.path(&yard.public_key("publisher")), post.office.path("publisher.pub"))
            .unwrap();
    }
    yard.write_config();
    let hand_over = |to, bundle: &str| {
        let key = agent_os_audit_log::read_signing_key(&yard.path("fleet.key")).unwrap();
        push(&yard.path("fleet.json"), key, "dana", to, bundle).map_err(|e| e.to_string())
    };
    let installed = |post: &Post| fs::read_to_string(post.office.path("acme.bundle")).ok();

    // Every gateway is named, also those that did not take it.
    let good = policy_bundle(2, &publisher);
    let results = hand_over((None, None), &good).unwrap();
    let expected = [
        ("acme/berlin", None),
        ("acme/lagos", None),
        ("globex/osaka", Some("the gateway refused: the configuration has no `policy_bundle`")),
        ("globex/quito", Some("the gateway refused: not allowed for this person")),
        ("globex/tokyo", Some("this gateway can only be looked at from here")),
    ];
    let expected =
        expected.map(|(name, why)| (name.to_owned(), why.map_or(Ok(()), |w| Err(w.to_owned()))));
    assert_eq!(results, expected);
    for post in [&berlin, &lagos] {
        assert_eq!(installed(post).as_ref(), Some(&good));
        drop(McpFirewall::open(&post.config(), SESSION).unwrap());
    }
    assert_eq!((installed(&closed), installed(&nobody)), (None, None));

    // The page's key is not a publisher's, and an old bundle stays old.
    let page = agent_os_audit_log::read_signing_key(&yard.path("fleet.key")).unwrap();
    let to = (Some("acme"), Some("berlin"));
    for (bundle, why) in [
        (policy_bundle(3, &page), "is not one of `publisher_public_keys`"),
        (policy_bundle(1, &publisher), "version 1 is older than version 2"),
    ] {
        let results = hand_over(to, &bundle).unwrap();
        assert!(results.len() == 1 && results[0].1.as_ref().unwrap_err().contains(why));
        assert_eq!(installed(&berlin).as_ref(), Some(&good));
    }
    assert!(hand_over(to, &good[1..]).unwrap_err().contains("cannot be read"));
    let nowhere = hand_over((Some("globex"), Some("berlin")), &good);
    assert_eq!(nowhere.unwrap_err(), "there is no such gateway");

    // Who holds the page's key still needs a role that may change the policy.
    for (person, role, may) in [
        ("sam", "admin", false),
        ("sam", "approver", false),
        ("kim", "approver", false),
        ("kim", "reviewer", true),
    ] {
        let id = format!("{person}-{role}");
        let request = json!({
            "contract_version": "1.5", "id": id, "tenant": "acme", "gateway": "berlin",
            "person": person, "role": role, "expires_at_ms": system_clock() + 20_000,
            "deed": {"install_policy": {"bundle": policy_bundle(4, &publisher)}},
        });
        let result = berlin.apply(&sign_statement(REQUEST, &request, &page).unwrap());
        let done = Ok(json!({"done": {"minutes": null}}));
        assert_eq!(result, if may { done } else { refused("not-allowed-for-this-person") });
    }

    // Both sides have it on record, by the hash that the audit log has as well.
    let hash = serde_json::from_str::<Value>(&good).unwrap()["sha256"].clone();
    let theirs = &lagos.control_log()[0]["payload"];
    assert_eq!(
        (&theirs["action"], &theirs["person"]),
        (&json!("fleet_install_policy"), &json!("fleet:dana"))
    );
    let ours = yard.own_log();
    assert_eq!(ours[0]["payload"]["action"], "install_policy");
    assert_eq!(ours[1]["payload"]["detail"]["outcome"], "done");
    let log = fs::read_to_string(&lagos.office.config.audit_log).unwrap();
    let activated: Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
    for bundle in [&theirs["detail"]["bundle"], &ours[0]["payload"]["detail"]["bundle"]] {
        assert_eq!((bundle, &activated["payload"]["sha256"]), (&hash, &hash));
    }
}

#[test]
fn a_protected_log_is_searched_and_answered_as_far_as_it_opens() {
    let mut yard = Yard::new();
    let people = json!({"sam": "approver"});
    let modes = [("berlin", Mode::Encrypt), ("lagos", Mode::Hash), ("osaka", Mode::Encrypt)];
    let posts = modes.map(|(name, mode)| {
        let post = Post::at(balanced().protected(mode), &mut yard, "acme", name, &people);
        let mut firewall = post.office.firewall();
        let held = post.ask(&mut firewall, "Bob@corp.example").1;
        post.collect(&yard);
        // The page has no keys for the last one.
        if name != "osaka" {
            let file = format!("{name}.keys");
            fs::copy(post.office.path("audit.keys"), yard.path(&file)).unwrap();
            yard.tenants["acme"][name]["log_keys"] = json!(file);
        }
        (post, firewall, held)
    });
    let page = yard.open();
    let sam = page.invite("sam", "approver", &["acme"]);
    // Their approvers have not done anything yet.
    let is_waiting = |g: &Value| g["state"] == "waiting" && g["detail"].is_null();
    assert!(gateways(&page.fleet("")).iter().all(is_waiting));
    let found = |text: &str| {
        let found = page.search(&format!("text={text}"));
        let mut names: Vec<_> =
            found.iter().map(|e| e["gateway"].as_str().unwrap().to_owned()).collect();
        names.sort();
        names.dedup();
        names
    };
    // By any part where it opens, and only by all of it where there are hashes.
    assert_eq!(found("bob%40corp"), ["berlin"]);
    assert_eq!(found("Bob%40corp.example"), ["berlin", "lagos"]);
    assert_eq!(found("email.send").len(), 3);
    let hash = Keyring::read(&yard.path("lagos.keys")).unwrap().hashes("Bob@corp.example");
    assert_eq!(found(&hash[0].replace(':', "%3A")), ["lagos"]);
    for event in page.search("waiting=true") {
        let is_open = event["gateway"] == "berlin";
        assert_eq!(event["payload"].get("privacy").is_none(), is_open, "{event}");
        assert!(!event.to_string().contains("sealed"));
    }

    for (post, mut firewall, held) in posts {
        let is_open = post.name == "berlin";
        let (code, answer) = sam.call("/api/answer", &post.answer(&held, "approve"));
        assert_eq!(code, if is_open { 200 } else { 409 }, "{answer}");
        if !is_open {
            assert_eq!(post.signed(), 0);
            assert_eq!(sam.call("/api/answer", &post.answer(&held, "deny")).0, 200);
        }
        let (route, _) = post.ask(&mut firewall, "Bob@corp.example");
        assert_eq!(is_forwarded(&route), is_open);
        // The gateway does not rely on the page for this.
        if post.name == "lagos" {
            let (_, other) = post.ask(&mut firewall, "eve@corp.example");
            let page = agent_os_audit_log::read_signing_key(&yard.path("fleet.key")).unwrap();
            let request = sign_statement(REQUEST, &post.request("x", &other), &page).unwrap();
            assert_eq!(post.apply(&request), refused("action-not-visible"));
        }
    }

    // A file that is not all keys is no reason to show less.
    fs::write(yard.path("berlin.keys"), "nothing").unwrap();
    let error = yard.start().unwrap_err();
    assert!(error.contains("berlin.keys"), "{error}");
}

#[test]
fn invariant_07_a_log_with_an_event_that_does_not_open_is_not_shown() {
    let mut yard = Yard::new();
    let setup = balanced().protected(Mode::Encrypt);
    let post = Post::at(setup, &mut yard, "acme", "berlin", &json!({}));
    let mut held = post.ask(&mut post.office.firewall(), "bob@corp.example").1;
    post.collect(&yard);
    fs::copy(post.office.path("audit.keys"), yard.path("berlin.keys")).unwrap();
    // Signed like any other, so somebody has the log key.
    held["action"]["target"] = json!("files.read");
    let id = held["decision"]["decision_id"].as_str().unwrap().to_owned();
    yard.gateway("acme", "lagos", &[("s", EventKind::Decision, held, Some(id), yard.now)]);
    yard.tenants["acme"]["lagos"]["log_keys"] = json!("berlin.keys");
    let page = yard.open();
    page.search("text=files.read");
    let seen = page
        .until("the log is broken", |seen| gateways(seen).iter().any(|g| g["state"] == "broken"));
    let broken: Vec<_> = gateways(&seen).into_iter().filter(|g| g["state"] == "broken").collect();
    assert_eq!(broken.len(), 1, "{seen}");
    assert_eq!(broken[0]["name"], "lagos", "{seen}");
}
