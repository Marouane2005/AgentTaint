//! Budgets for tokens, money and network bytes, over the real listeners.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]
#![cfg(target_os = "linux")]

mod support;

use agent_os_audit_log::{AuditLog, Mode, read_signing_key, read_verifying_key};
use agent_os_contracts::{AuditSink, EventKind, NetworkPolicy};
use agent_os_gateway::agents::Agents;
use agent_os_gateway::egress::Egress;
use agent_os_gateway::interceptors::Interceptors;
use agent_os_gateway::workspace::{Workspace, ask, bind};
use agent_os_gateway::{
    AgentsConfig, Approver, BudgetsConfig, Chain, Config, ConfigError, Gateway, McpFirewall,
    ModelPrice, Resolution, Route, StartError, usage,
};
use agent_os_policy_engine::Preset;
use agent_os_scheduler::Limits;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::net::{body, send, status, with_length};
use support::office::Office;
use support::*;

const SECRET: &str = "a secret of the reporter, 32 long";
const OK: &str = "HTTP/1.1 200 OK\r\n";

/// Counts what goes in and out of a server.
#[derive(Clone)]
struct Server {
    address: SocketAddr,
    bytes: Arc<AtomicU64>,
}

impl Server {
    /// Answers every connection with `reply`, once a whole request is there.
    fn start(reply: impl Fn(&str) -> String + Send + Sync + 'static) -> Self {
        Self::handle(move |mut stream, bytes| {
            let (mut request, mut part) = (Vec::new(), [0; 4096]);
            loop {
                let read = stream.read(&mut part).unwrap_or(0);
                bytes.fetch_add(read as u64, Ordering::SeqCst);
                request.extend_from_slice(&part[..read]);
                let text = String::from_utf8_lossy(&request);
                let length = text.split("content-length: ").nth(1);
                let length = length.map_or(0, |l| l.split("\r\n").next().unwrap().parse().unwrap());
                let done = text.split_once("\r\n\r\n").is_some_and(|(_, b)| b.len() >= length);
                if done || read == 0 {
                    break;
                }
            }
            let _ = stream.write_all(reply(&String::from_utf8_lossy(&request)).as_bytes());
        })
    }

    fn echo() -> Self {
        Self::handle(|mut stream, bytes| {
            let mut part = [0; 4096];
            while let Ok(read @ 1..) = stream.read(&mut part) {
                bytes.fetch_add(read as u64, Ordering::SeqCst);
                if stream.write_all(&part[..read]).is_err() {
                    break;
                }
            }
        })
    }

    fn handle(serve: impl Fn(TcpStream, &AtomicU64) + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Self { address: listener.local_addr().unwrap(), bytes: Arc::default() };
        let (bytes, serve) = (Arc::clone(&server.bytes), Arc::new(serve));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (bytes, serve) = (Arc::clone(&bytes), Arc::clone(&serve));
                std::thread::spawn(move || serve(stream.unwrap(), &bytes));
            }
        });
        server
    }

    fn received(&self) -> u64 {
        self.bytes.load(Ordering::SeqCst)
    }
}

/// A gateway with every listener, whose agent holds a capability with limits.
struct Site {
    office: Office,
    chain: Chain,
    firewall: Arc<Mutex<McpFirewall>>,
    proxy: SocketAddr,
}

impl Site {
    /// `limits` are arguments of `capability issue`.
    fn new(server: Option<&Server>, limits: &[&str]) -> Self {
        Self::with(server, limits, |setup| setup)
    }

    fn with(server: Option<&Server>, limits: &[&str], change: impl FnOnce(Setup) -> Setup) -> Self {
        let origins = server.map(|s| ["http", "https"].map(|p| format!("{p}://{}/", s.address)));
        let mut allowlist: Vec<String> = origins.into_iter().flatten().collect();
        allowlist.extend(["*@corp.example".to_owned(), "curl".to_owned()]);
        let mut setup = Setup::with_workspace(Preset::Balanced, allowlist).recorded();
        std::fs::write(setup.path("reporter.secret"), format!("{SECRET}\n")).unwrap();
        let price = ModelPrice {
            input_micros_per_million: 3_000_000,
            output_micros_per_million: 15_000_000,
            max_output_tokens: 1_000,
        };
        setup.config.agents = Some(AgentsConfig {
            issuer_key: Some(setup.path("issuer.key")),
            limits: Limits { max_repeats: 1_000, ..Limits::default() },
        });
        setup.config.egress_allow_internal = server.iter().map(|s| s.address.to_string()).collect();
        setup.config.budgets = Some(BudgetsConfig {
            models: [("small".to_owned(), price)].into(),
            model_endpoints: server
                .iter()
                .map(|s| format!("http://{}", s.address).parse().unwrap())
                .collect(),
            reporter_secret_file: Some(setup.path("reporter.secret")),
        });
        let office = Office::in_setup(change(setup));
        let folder = office.setup.workspace().display().to_string();
        let mut more = vec!["--resource", "*", "--resource", &folder];
        let operations = ["http_request", "shell_exec", "agent_spawn", "ipc_send"];
        more.extend(operations.iter().flat_map(|name| ["--operation", *name]));
        more.extend(["--children", "5", "--calls", "1000"]);
        more.extend(limits);
        let chain = office.grant("lead", None, &more);
        Self::open(office, chain)
    }

    fn open(office: Office, chain: Chain) -> Self {
        let firewall = Arc::new(Mutex::new(office.firewall(&chain)));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = listener.local_addr().unwrap();
        let (shared, internal) =
            (Arc::clone(&firewall), office.setup.config.egress_allow_internal.clone());
        std::thread::spawn(move || Egress::serve(&listener, shared, internal));
        let site = Self { office, chain, firewall, proxy };
        let config = &site.office.setup.config;
        let agents = Agents::new(config, Arc::clone(&site.firewall), "/nowhere".into()).unwrap();
        let listener = bind(&site.socket("agents")).unwrap();
        std::thread::spawn(move || agents.serve(&listener));
        let interceptors = Interceptors::new(Arc::clone(&site.firewall));
        let listener = bind(&site.socket("interceptors")).unwrap();
        std::thread::spawn(move || interceptors.serve(&listener));
        site
    }

    /// Another gateway that knows only what is in the log.
    fn restarted(self) -> Self {
        // The log has one writer.
        *self.firewall.lock().unwrap() = balanced().firewall();
        Self::open(self.office, self.chain)
    }

    fn socket(&self, name: &str) -> PathBuf {
        self.office.setup.path(&format!("{name}-{}.sock", self.proxy.port()))
    }

    fn get(&self, server: &Server, path: &str) -> String {
        send(self.proxy, &format!("GET http://{}{path} HTTP/1.1\r\n\r\n", server.address))
    }

    fn post(&self, server: &Server, text: &str) -> String {
        let head = format!("POST http://{}/v1/messages HTTP/1.1\r\n", server.address);
        send(self.proxy, &with_length(&head, text))
    }

    fn report(&self, secret: &str, mut request: Value) -> Value {
        request["contract_version"] = json!("1.10");
        request["reporter_secret"] = json!(secret);
        ask(&self.socket("interceptors"), &request).unwrap()
    }

    fn reserve(&self, input: u64, output: u64) -> Value {
        let asked = json!({"model": "small", "input_tokens": input, "max_output_tokens": output});
        self.report(SECRET, json!({"reserve": asked}))
    }

    fn agent(&self, chain: &Chain, mut request: Value) -> Value {
        request["capability"] = json!(chain);
        ask(&self.socket("agents"), &request).unwrap()
    }

    /// What the log says that the capability at the end of `chain` has used.
    fn used(&self, chain: &Chain) -> Value {
        let setup = &self.office.setup;
        let key = read_verifying_key(&setup.path("log.pub")).unwrap();
        let id = &chain.last().unwrap().claims.revocation_id;
        let all = usage(&setup.config, key).unwrap();
        all.into_iter().find(|c| c["capability"] == id.as_str()).unwrap()["used"].clone()
    }

    fn network(&self) -> u64 {
        self.used(&self.chain)["network_bytes"].as_u64().unwrap()
    }

    /// Waits for a transfer that has ended to be settled.
    fn settled(&self) -> u64 {
        let open = || {
            let log = log(&self.office.setup);
            let decision = |e: &&Value| e["payload"]["reserved"]["network_bytes"].is_u64();
            let reserved = log.iter().filter(decision).count();
            let settled = log.iter().filter(|e| {
                e["payload"]["settled"] == true && e["event"]["decision_id"].is_string()
            });
            reserved - settled.count()
        };
        for _ in 0..200 {
            if open() == 0 {
                return self.network();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("{} transfers are not settled", open());
    }

    fn approve(&self, decision: &str) {
        let setup = &self.office.setup;
        let key = read_verifying_key(&setup.path("log.pub")).unwrap();
        let approver = Approver::new(&setup.config, setup.approver_key(), key, "owner");
        approver.resolve(decision, Resolution::Approve(Duration::from_secs(60))).unwrap();
    }
}

fn log(setup: &Setup) -> Vec<Value> {
    let log = std::fs::read_to_string(&setup.config.audit_log).unwrap();
    log.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn page(bytes: usize) -> impl Fn(&str) -> String + Send + Sync {
    move |_| with_length(OK, &"x".repeat(bytes))
}

fn decision_in(answer: &str) -> String {
    let (_, rest) = answer.split_once("x-agenttaint-decision: ").unwrap();
    rest.split("\r\n").next().unwrap().to_owned()
}

fn read_mail(firewall: &mut McpFirewall, id: u64, chain: Option<&Chain>) -> Route {
    let mut message: Value =
        serde_json::from_str(&call(id, "email.read", json!({"message_id": id}))).unwrap();
    if let Some(chain) = chain {
        message["params"]["_meta"] = json!({"agenttaint/capability": chain});
    }
    firewall.from_client(&message.to_string())
}

fn result(id: u64, bytes: usize) -> String {
    let content = json!([{"type": "text", "text": "x".repeat(bytes)}]);
    json!({"jsonrpc": "2.0", "id": id, "result": {"content": content}}).to_string()
}

fn reason(route: &Route) -> String {
    let Route::Reply(text) = route else { panic!("not refused: {route:?}") };
    let reply: Value = serde_json::from_str(text).unwrap();
    reply["result"]["_meta"]["agenttaint/decision"]["reason"].as_str().unwrap().to_owned()
}

#[test]
fn invariant_13_concurrent_transfers_stay_within_one_limit() {
    let server = Server::start(page(20_000));
    let site = Site::new(Some(&server), &["--network-bytes", "150000"]);
    assert_eq!(status(&site.get(&server, "/first")), 200);
    let answers: Vec<String> = std::thread::scope(|scope| {
        let ask = |n: usize| {
            let (site, server) = (&site, &server);
            scope.spawn(move || site.get(server, &format!("/{n}")))
        };
        let asked: Vec<_> = (0..16).map(ask).collect();
        asked.into_iter().map(|a| a.join().unwrap()).collect()
    });
    let whole = answers.iter().filter(|a| status(a) == 200).count();
    // Too many at once can use all of it up before any of them is complete.
    assert!(whole <= 6, "{whole} more answers of 20000 bytes got through");
    for refused in answers.iter().filter(|a| status(a) != 200) {
        assert_eq!(status(refused), 403, "{refused}");
        assert!(refused.contains("budget"), "{refused}");
        assert!(!refused.contains("xxx"), "part of a page was let through: {refused}");
    }
    let used = site.settled();
    assert!(used <= 150_000, "{used}");
    assert!(used >= server.received() + 20_000 * (1 + whole as u64), "{used}");
    site.office.setup.check_replay();
}

#[test]
fn both_directions_are_counted_to_the_byte() {
    let server = Server::start(page(5_000));
    let site = Site::new(Some(&server), &["--network-bytes", "1000000"]);
    let answer = site.get(&server, "/report");
    assert_eq!(status(&answer), 200, "{answer}");
    let sent = with_length(OK, &"x".repeat(5_000)).len() as u64;
    assert_eq!(site.settled(), server.received() + sent);

    // One that cannot be reached costs nothing.
    let gone = Server { address: "127.0.0.1:1".parse().unwrap(), bytes: Arc::default() };
    let before = site.network();
    let _ = site.get(&gone, "/");
    assert_eq!(site.settled(), before);
    site.office.setup.check_replay();
}

#[test]
fn a_tunnel_is_cut_at_the_limit() {
    let server = Server::echo();
    let site = Site::new(Some(&server), &["--network-bytes", "60000"]);
    let tunnel = |bytes: usize| {
        let mut stream = TcpStream::connect(site.proxy).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let head = format!("CONNECT {} HTTP/1.1\r\n\r\n", server.address);
        stream.write_all(head.as_bytes()).unwrap();
        let mut answer = [0; 39];
        stream.read_exact(&mut answer).unwrap();
        assert_eq!(status(&String::from_utf8_lossy(&answer)), 200);
        let mut other = stream.try_clone().unwrap();
        let sender = std::thread::spawn(move || {
            let _ = other.write_all(&[&[0x16][..], &vec![7; bytes - 1]].concat());
            let _ = other.shutdown(Shutdown::Write);
        });
        let mut echoed = Vec::new();
        let _ = stream.read_to_end(&mut echoed);
        sender.join().unwrap();
        echoed.len() as u64
    };
    assert_eq!(tunnel(10_000), 10_000);
    assert_eq!(site.settled(), 20_000);
    let echoed = tunnel(1_000_000);
    assert_eq!(site.settled(), 60_000);
    assert!(server.received() + 10_000 + echoed <= 60_000);

    // From here on the agent waits for its owner, whatever it asks for.
    let answer = send(site.proxy, &format!("CONNECT {} HTTP/1.1\r\n\r\n", server.address));
    assert!(status(&answer) == 403 && answer.contains("budget-exhausted"), "{answer}");
    let mut firewall = site.firewall.lock().unwrap();
    assert_eq!(reason(&read_mail(&mut firewall, 1, None)), "budget-exhausted");
    drop(firewall);
    site.office.setup.check_replay();
}

#[test]
fn invariant_13_an_exhausted_agent_waits_for_its_owner_also_after_a_restart() {
    let site = Site::new(None, &["--network-bytes", "2000"]);
    let mut firewall = site.firewall.lock().unwrap();
    // Too much, and nothing of it reaches the agent.
    assert!(matches!(read_mail(&mut firewall, 2, None), Route::Forward(_)));
    let Route::Forward(text) = firewall.from_server(&result(2, 3000)) else { panic!("dropped") };
    assert!(text.contains("the network budget is used up") && !text.contains("xxx"), "{text}");
    assert_eq!(reason(&read_mail(&mut firewall, 3, None)), "budget-exhausted");
    let list = r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#;
    let Route::Reply(text) = firewall.from_client(list) else { panic!("sent") };
    assert!(text.contains("not sent: the network budget is used up"), "{text}");
    drop(firewall);
    assert_eq!(site.network(), 2_000);

    let site = site.restarted();
    let mut firewall = site.firewall.lock().unwrap();
    assert_eq!(reason(&read_mail(&mut firewall, 3, None)), "budget-exhausted");
    let held = log(&site.office.setup).pop().unwrap();
    let shortage = &held["payload"]["shortages"][0];
    assert_eq!((&shortage["budget"], &shortage["used"]), (&json!("network_bytes"), &json!(2000)));
    site.approve(held["event"]["decision_id"].as_str().unwrap());
    // Released once, with its answer. Everything else keeps waiting.
    assert_eq!(reason(&read_mail(&mut firewall, 5, None)), "budget-exhausted");
    assert!(matches!(read_mail(&mut firewall, 3, None), Route::Forward(_)));
    let Route::Forward(text) = firewall.from_server(&result(3, 5000)) else { panic!("dropped") };
    assert!(text.contains("xxx"), "{text}");
    assert_eq!(reason(&read_mail(&mut firewall, 3, None)), "budget-exhausted");
    drop(firewall);
    assert!(site.network() > 7_000);
    site.office.setup.check_replay();
}

#[test]
fn invariant_13_a_protected_log_says_what_is_used_up() {
    for mode in [Mode::Hash, Mode::Encrypt] {
        let limits = ["--network-bytes", "2000", "--tokens", "5000"];
        let site = Site::with(None, &limits, |setup| setup.protected(mode));
        let id = site.reserve(900, 100)["reserved"]["id"].clone();
        let used = json!({"id": id, "model": "small", "input_tokens": 300, "output_tokens": 0});
        assert_eq!(site.report(SECRET, json!({"usage": used}))["counted"]["tokens"], 300);
        assert!(site.reserve(700, 0)["reserved"].is_object());
        let mut firewall = site.firewall.lock().unwrap();
        assert!(matches!(read_mail(&mut firewall, 1, None), Route::Forward(_)));
        firewall.from_server(&result(1, 3000));
        assert_eq!(reason(&read_mail(&mut firewall, 2, None)), "budget-exhausted");
        drop(firewall);
        let before = site.used(&site.chain);
        assert_eq!((&before["tokens"], &before["network_bytes"]), (&json!(1000), &json!(2000)));
        assert_eq!(before["calls"], 3);

        let site = site.restarted();
        assert_eq!(site.agent(&site.chain, json!({"budget": {}}))["budget"]["used"], before);
        let mut firewall = site.firewall.lock().unwrap();
        assert_eq!(reason(&read_mail(&mut firewall, 2, None)), "budget-exhausted");
        drop(firewall);
        let key = read_verifying_key(&site.office.setup.path("log.pub")).unwrap();
        let mut config = site.office.setup.config.clone();
        config.privacy = None;
        assert!(usage(&config, key).is_err(), "read without the keys");
        site.office.setup.check_replay();
    }
}

#[test]
fn invariant_02_a_charge_that_cannot_be_read_is_not_forgotten() {
    for (kind, payload) in [
        (EventKind::BudgetCharged, json!({"used": "a lot"})),
        (EventKind::Decision, json!({"verdict": "ALLOW"})),
    ] {
        let office = Office::new();
        let config = &office.setup.config;
        let key = read_signing_key(&office.setup.path("log.key")).unwrap();
        let mut log = AuditLog::open(&config.audit_log, key, 4, 0, |_| {}).unwrap();
        log.append(SESSION, kind, &payload, None, 1).unwrap();
        drop(log);
        assert!(matches!(Gateway::open(config), Err(StartError::Uncounted(0))), "{kind:?}");
        let key = read_verifying_key(&office.setup.path("log.pub")).unwrap();
        assert!(usage(config, key).is_err(), "{kind:?}");
    }
}

#[test]
fn a_capability_that_is_not_genuine_has_no_budget() {
    let site = Site::new(None, &["--network-bytes", "2000"]);
    let mut forged = site.chain.clone();
    forged[0].claims.budget.max_network_bytes = Some(u64::MAX);
    let mut firewall = site.firewall.lock().unwrap();
    firewall.gateway().present(forged);
    let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let Route::Reply(text) = firewall.from_client(list) else { panic!("sent") };
    assert!(text.contains("not sent"), "{text}");
}

#[test]
fn the_same_request_to_a_model_is_still_a_loop() {
    let answer = r#"{"usage":{"prompt_tokens":1,"completion_tokens":1}}"#;
    let server = Server::start(move |_| with_length(OK, answer));
    let site = Site::with(Some(&server), &["--tokens", "1000000"], |mut setup| {
        setup.config.agents.as_mut().unwrap().limits.max_repeats = 2;
        setup
    });
    let ask = || site.post(&server, r#"{"model":"small","input":"again"}"#);
    assert_eq!((status(&ask()), status(&ask())), (200, 200));
    let answer = ask();
    assert!(status(&answer) == 403 && answer.contains("repeated-action"), "{answer}");
    site.settled();
    // Reservations of one size are not one request.
    assert!((0..4).all(|_| site.reserve(10, 10)["reserved"].is_object()));
    site.office.setup.check_replay();
}

#[test]
fn invariant_10_what_a_helper_uses_counts_for_everyone_above_it() {
    let site = Site::new(None, &["--network-bytes", "5000", "--tokens", "100"]);
    let spawn = |name: &str, more: Value| {
        let mut new = json!({
            "name": name, "operations": ["mcp_tool"], "resources": ["email.*"],
            "calls": 50, "children": 0, "minutes": 5,
        });
        new.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        let answer = site.agent(&site.chain, json!({"spawn": new}));
        let chain = answer.get("capability").map(|c| serde_json::from_value(c.clone()).unwrap());
        chain.ok_or_else(|| answer["refused"]["reason"].clone())
    };
    let small: Chain = spawn("small", json!({"network_bytes": 1000})).unwrap();
    let heir: Chain = spawn("heir", json!({})).unwrap();
    assert_eq!(heir[1].claims.budget.max_network_bytes, Some(5000));
    assert_eq!(heir[1].claims.budget.max_tokens, Some(100));
    assert_eq!(spawn("greedy", json!({"tokens": 101})), Err(json!("capability-not-granted")));

    let mut firewall = site.firewall.lock().unwrap();
    assert!(matches!(read_mail(&mut firewall, 1, Some(&small)), Route::Forward(_)));
    firewall.from_server(&result(1, 2000));
    assert_eq!(reason(&read_mail(&mut firewall, 2, Some(&small))), "budget-exhausted");
    // Its own limit, not that of the others.
    assert!(matches!(read_mail(&mut firewall, 2, Some(&heir)), Route::Forward(_)));
    firewall.from_server(&result(2, 9000));
    drop(firewall);
    assert_eq!(site.used(&small)["network_bytes"], 1000);
    assert_eq!(site.used(&heir)["network_bytes"], 4000);
    assert_eq!(site.network(), 5000);
    // The tree has used up all of it, so its root waits as well.
    let mut firewall = site.firewall.lock().unwrap();
    assert_eq!(reason(&read_mail(&mut firewall, 3, None)), "budget-exhausted");
    drop(firewall);
    let budget = site.agent(&heir, json!({"budget": {}}))["budget"].clone();
    assert_eq!(budget["limits"]["max_network_bytes"], 5000);
    assert_eq!(budget["used"]["network_bytes"], 4000);
    assert_eq!(budget["left"]["network_bytes"], 0);
    assert_eq!(budget["left"]["tokens"], 100);
    site.office.setup.check_replay();
}

#[test]
fn only_the_reporter_can_reserve_and_report_tokens() {
    let site = Site::new(None, &["--tokens", "3000", "--cost-micros", "20000"]);
    let asked = json!({"reserve": {"model": "small", "input_tokens": 10}});
    for secret in ["", "wrong", &SECRET[1..]] {
        let answer = site.report(secret, asked.clone());
        assert!(answer["error"].as_str().unwrap().contains("reporter_secret"), "{answer}");
    }
    let mut unknown = asked.clone();
    unknown["reserve"]["model"] = json!("large");
    let answer = site.report(SECRET, unknown);
    assert!(answer["error"].as_str().unwrap().contains("price table"), "{answer}");
    assert!(log(&site.office.setup).is_empty(), "something was decided");

    // 1000 * 3 + 500 * 15 millionths.
    let reserved = site.reserve(1_000, 500)["reserved"].clone();
    assert_eq!((&reserved["tokens"], &reserved["cost_micros"]), (&json!(1500), &json!(10_500)));
    let used = json!({"id": reserved["id"], "model": "small", "input_tokens": 900,
        "output_tokens": 100});
    let answer = site.report("wrong", json!({"usage": used}));
    assert!(answer["error"].is_string(), "{answer}");
    let answer = site.report(SECRET, json!({"usage": used}));
    assert_eq!(answer["counted"], json!({"tokens": 1000, "cost_micros": 4200}));
    // Settled once and for all.
    assert!(site.report(SECRET, json!({"usage": used}))["error"].is_string());
    let used = site.used(&site.chain);
    assert_eq!((&used["tokens"], &used["cost_micros"]), (&json!(1000), &json!(4200)));

    // The answer of a tool is not a report, whatever it says.
    let mut firewall = site.firewall.lock().unwrap();
    assert!(matches!(read_mail(&mut firewall, 1, None), Route::Forward(_)));
    let fake = json!({"jsonrpc": "2.0", "id": 1, "result": {"content": [],
        "usage": {"input_tokens": 0, "output_tokens": 0}}});
    firewall.from_server(&fake.to_string());
    drop(firewall);
    assert_eq!(site.used(&site.chain)["tokens"], 1000);
    let recording = std::fs::read_to_string(site.office.setup.path("recording")).unwrap();
    assert!(!recording.contains(SECRET), "the secret was recorded");
    site.office.setup.check_replay();
}

#[test]
fn invariant_13_concurrent_reservations_stay_within_the_limit_and_survive_a_restart() {
    let site = Site::new(None, &["--tokens", "10000"]);
    let answers: Vec<Value> = std::thread::scope(|scope| {
        let asked: Vec<_> = (0..12).map(|_| scope.spawn(|| site.reserve(900, 100))).collect();
        asked.into_iter().map(|a| a.join().unwrap()).collect()
    });
    let reserved: Vec<_> = answers.iter().filter_map(|a| a["reserved"]["id"].as_str()).collect();
    assert_eq!(reserved.len(), 10);
    let refused = answers.iter().filter(|a| a["refused"]["reason"] == "budget-exhausted");
    assert_eq!(refused.count(), 2);

    // What was not settled stays counted, and can still be settled.
    let site = site.restarted();
    assert_eq!(site.used(&site.chain)["tokens"], 10_000);
    assert_eq!(site.reserve(1, 0)["refused"]["verdict"], "CONFIRM");
    let used = |id: &str, input: u64| {
        let used = json!({"id": id, "model": "small", "input_tokens": input, "output_tokens": 0});
        site.report(SECRET, json!({"usage": used}))
    };
    assert_eq!(used(reserved[0], 400)["counted"]["tokens"], 400);
    assert!(site.reserve(600, 0)["reserved"].is_object());
    // A model that used more than was reserved has used it all the same.
    assert_eq!(used(reserved[1], 5_000)["counted"]["tokens"], 5_000);
    let held = site.reserve(10, 0)["refused"].clone();
    assert_eq!(held["reason"], "budget-exhausted");
    assert_eq!(site.used(&site.chain)["tokens"], 14_000);
    site.approve(held["id"].as_str().unwrap());
    assert!(site.reserve(10, 0)["reserved"].is_object());
    assert!(site.reserve(10, 0)["refused"].is_object(), "the approval worked twice");
    site.office.setup.check_replay();
}

#[test]
fn usage_is_recognised_at_model_servers_the_operator_named() {
    let server = Server::start(|request| match body(request) {
        text if text.contains("bad") => with_length("HTTP/1.1 400 Bad Request\r\n", "{}"),
        text if text.contains("silent") => with_length(OK, r#"{"choices":[]}"#),
        _ => with_length(OK, r#"{"usage":{"prompt_tokens":20,"completion_tokens":30}}"#),
    });
    let site = Site::new(Some(&server), &["--tokens", "2500"]);
    let ask = |text: &str| {
        let body = json!({"model": "small", "max_tokens": 1000, "input": text}).to_string();
        (site.post(&server, &body), body.len() as u64)
    };
    let tokens = || {
        site.settled();
        site.used(&site.chain)["tokens"].as_u64().unwrap()
    };
    let (answer, _) = ask("hello");
    assert_eq!(status(&answer), 200, "{answer}");
    assert_eq!(tokens(), 50);
    // 20 * 3 + 30 * 15 millionths.
    assert_eq!(site.used(&site.chain)["cost_micros"], 510);
    assert_eq!(status(&ask("bad").0), 400);
    assert_eq!(tokens(), 50);
    // A server that does not say what it used is taken to have used it all.
    let (answer, bytes) = ask("silent");
    assert_eq!(status(&answer), 200, "{answer}");
    assert_eq!(tokens(), 50 + bytes + 1000);

    let before = server.received();
    for text in [r#"{"model":"large"}"#, "plain"] {
        let answer = site.post(&server, text);
        assert!(status(&answer) == 403 && answer.contains("not sent"), "{answer}");
    }
    ask("silent");
    let after = server.received();
    let (answer, _) = ask("hello");
    assert!(status(&answer) == 403 && answer.contains("budget-exhausted"), "{answer}");
    assert_eq!(server.received(), after, "sent without a budget for it");
    assert!(after > before);
    // The owner lets this one request through.
    site.approve(&decision_in(&answer));
    assert_eq!(status(&ask("hello").0), 200);
    assert_eq!(status(&ask("hello").0), 403);
    site.settled();
    site.office.setup.check_replay();
}

#[test]
fn a_sandboxed_command_uses_the_budget_of_its_session() {
    let server = Server::start(page(5_000));
    let mut site = Site::new(Some(&server), &["--network-bytes", "9000"]);
    let config = &mut site.office.setup.config;
    let address = site.proxy.to_string();
    config.workspace.as_mut().unwrap().network = NetworkPolicy::ProxyOnly { address };
    let workspace = Workspace::new(config, Arc::clone(&site.firewall), sandbox_program()).unwrap();
    let listener = bind(&site.socket("workspace")).unwrap();
    std::thread::spawn(move || workspace.serve(&listener));
    let shell = json!({"shell": {"command": format!("curl -s http://{}/data", server.address)}});
    let run = || ask(&site.socket("workspace"), &shell).unwrap();
    let answer = run();
    if answer["error"].as_str().is_some_and(|e| e.contains("not run")) {
        // Without isolation there is no sandbox to run it in.
        return;
    }
    assert_eq!(answer["stdout"].as_str().map(str::len), Some(5_000), "{answer}");
    let used = site.settled();
    assert_eq!(used, server.received() + with_length(OK, &"x".repeat(5_000)).len() as u64);
    let answer = run();
    assert!(answer["stdout"].as_str().unwrap().contains("budget is used up"), "{answer}");
    assert_eq!(site.settled(), 9_000);
    assert_eq!(run()["refused"]["reason"], "budget-exhausted");
}

#[test]
fn a_capability_without_limits_works_and_is_logged_as_before() {
    let server = Server::start(page(5_000));
    let site = Site::new(Some(&server), &[]);
    let budget = serde_json::to_value(&site.chain[0].claims.budget).unwrap();
    // The signature is over these, so an old token must not get new fields.
    assert_eq!(budget, json!({"max_calls": 1000, "max_children": 5}));
    assert_eq!(status(&site.get(&server, "/")), 200);
    let mut firewall = site.firewall.lock().unwrap();
    assert!(matches!(read_mail(&mut firewall, 1, None), Route::Forward(_)));
    firewall.from_server(&result(1, 10));
    drop(firewall);
    let text = std::fs::read_to_string(&site.office.setup.config.audit_log).unwrap();
    assert!(!text.contains("budget_charged") && !text.contains("reserved"), "{text}");
    assert_eq!(site.network(), 0);
    let left = &site.agent(&site.chain, json!({"budget": {}}))["budget"]["left"];
    assert!(left["network_bytes"].is_null() && left["calls"].is_u64(), "{left}");
    site.office.setup.check_replay();
}

#[test]
fn a_limit_of_zero_allows_only_what_does_not_need_any() {
    let server = Server::start(page(1));
    let site = Site::new(Some(&server), &["--network-bytes", "0"]);
    let answer = site.get(&server, "/");
    assert!(answer.contains("budget-exhausted"), "{answer}");
    assert_eq!(server.received(), 0);
    let message = json!({"send": {"to": "lead", "message": "a note"}});
    assert_eq!(site.agent(&site.chain, message)["sent"], "lead");
}

#[test]
fn the_command_line_sets_limits_and_shows_what_is_used() {
    let site = Site::new(None, &["--tokens", "3000", "--cost-micros", "20000"]);
    let office = &site.office;
    let helper = office.grant("helper", Some(&site.chain), &["--tokens", "500"]);
    let budget = &helper[1].claims.budget;
    assert_eq!((budget.max_tokens, budget.max_cost_micros), (Some(500), Some(20_000)));
    assert_eq!(budget.max_network_bytes, None);
    assert!(site.reserve(100, 0)["reserved"].is_object());

    let path = |name: &str| office.setup.path(name).to_str().unwrap().to_owned();
    let (config, key) = (path("agenttaint.json"), path("log.pub"));
    let shown = |session: &str| {
        let arguments = ["usage", "--config", &config, "--log-public-key", &key];
        office.cli(&[&arguments[..], &["--session", session]].concat())
    };
    let line: Value = serde_json::from_str(&shown(SESSION)).unwrap();
    assert_eq!((&line["agent"], &line["used"]["tokens"]), (&json!("lead"), &json!(100)));
    assert_eq!(line["limits"]["max_cost_micros"], 20_000);
    assert_eq!(shown("other"), "");
}

#[test]
fn settings_that_could_not_be_enforced_are_refused() {
    let site = Site::new(None, &[]);
    let path = site.office.setup.path("agenttaint.json");
    let text = std::fs::read_to_string(&path).unwrap();
    let load = |change: &dyn Fn(&mut Value)| {
        let mut config: Value = serde_json::from_str(&text).unwrap();
        change(&mut config);
        std::fs::write(&path, config.to_string()).unwrap();
        Config::load(&path)
    };
    load(&|_| {}).unwrap();
    for url in ["https://api.example", "http://api.example/v1", "http://u:p@api.example"] {
        let error = load(&|c| c["budgets"]["model_endpoints"] = json!([url])).unwrap_err();
        assert!(matches!(error, ConfigError::ModelEndpoint(_)), "{url}: {error}");
    }
    let error = load(&|c| {
        c["capabilities"] = Value::Null;
        c["agents"] = Value::Null;
    });
    assert!(matches!(error, Err(ConfigError::BudgetsWithoutCapabilities)), "{error:?}");
    let inside = site.office.setup.workspace().join("secret");
    let error = load(&|c| c["budgets"]["reporter_secret_file"] = json!(inside));
    assert!(matches!(error, Err(ConfigError::Exposed(_))), "{error:?}");

    std::fs::write(site.office.setup.path("reporter.secret"), "short").unwrap();
    let answer = site.report("short", json!({"reserve": {"model": "small", "input_tokens": 1}}));
    assert!(answer["error"].as_str().unwrap().contains("shorter than"), "{answer}");
    assert!(Path::new(&path).exists());
}
