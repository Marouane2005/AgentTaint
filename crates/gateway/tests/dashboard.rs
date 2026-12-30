//! The local dashboard, over real sockets: who gets in, what a page elsewhere
//! can make a browser do, and what an answer is worth.
#![cfg(unix)]
#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

mod support;

use agent_os_audit_log::{Mode, read_verifying_key};
use agent_os_gateway::dashboard::Dashboard;
use agent_os_gateway::mcp_http::bind;
use agent_os_gateway::{Approver, Config, McpFirewall, Route};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;
use support::net::{body, header, send, status, with_length};
use support::office::Office;
use support::*;

struct Page {
    address: SocketAddr,
    token: String,
    cookie: String,
}

impl Page {
    fn open(setup: &Setup) -> Self {
        Self::with_time(setup, Duration::from_secs(60))
    }

    fn with_time(setup: &Setup, valid_for: Duration) -> Self {
        let log_key = read_verifying_key(&setup.path("log.pub")).unwrap();
        let approver = Approver::new(&setup.config, setup.approver_key(), log_key, "dana");
        let listener = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = listener.local_addr().unwrap();
        let (page, url) = Dashboard::new(&listener, &setup.config, approver, valid_for).unwrap();
        std::thread::spawn(move || page.serve(&listener));
        let token = url.strip_prefix(&format!("http://{address}/?token=")).unwrap();
        Self::enter(address, token)
    }

    /// Signs in with a token.
    fn enter(address: SocketAddr, token: &str) -> Self {
        let answer =
            send(address, &format!("GET /?token={token} HTTP/1.1\r\nHost: {address}\r\n\r\n"));
        assert_eq!((status(&answer), header(&answer, "location")), (303, Some("/")));
        let cookie = header(&answer, "set-cookie").unwrap().to_owned();
        Self { address, token: token.to_owned(), cookie }
    }

    /// The status that somebody gets from a page that starts now.
    fn try_enter(setup: &Setup, token: &str) -> u16 {
        let log_key = read_verifying_key(&setup.path("log.pub")).unwrap();
        let approver = Approver::new(&setup.config, setup.approver_key(), log_key, "dana");
        let listener = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = listener.local_addr().unwrap();
        let (page, _) = Dashboard::new(&listener, &setup.config, approver, Duration::ZERO).unwrap();
        std::thread::spawn(move || page.serve(&listener));
        let ask = format!("GET /?token={token} HTTP/1.1\r\nHost: {address}\r\n\r\n");
        status(&send(address, &ask))
    }

    /// Gives somebody a role, and signs in as them.
    fn invite(&self, name: &str, role: &str) -> Self {
        let (code, answer) = self.call("/api/people", &json!({"name": name, "role": role}));
        assert_eq!(code, 200, "{answer}");
        Self::enter(self.address, answer["token"].as_str().unwrap())
    }

    fn signed_in(&self) -> String {
        let pair = self.cookie.split(';').next().unwrap();
        format!("Host: {}\r\nCookie: other=1; {pair}\r\n", self.address)
    }

    fn get(&self, path: &str) -> String {
        send(self.address, &format!("GET {path} HTTP/1.1\r\n{}\r\n", self.signed_in()))
    }

    fn state(&self) -> Value {
        let answer = self.get("/api/state");
        assert_eq!(status(&answer), 200, "{answer}");
        serde_json::from_str(body(&answer)).unwrap()
    }

    fn post(&self, headers: &str, text: &str) -> String {
        self.post_to("/api/answer", headers, text)
    }

    fn post_to(&self, path: &str, headers: &str, text: &str) -> String {
        send(self.address, &with_length(&format!("POST {path} HTTP/1.1\r\n{headers}"), text))
    }

    /// Like the page itself does it.
    fn call(&self, path: &str, content: &Value) -> (u16, Value) {
        let csrf = self.state()["csrf"].as_str().unwrap().to_owned();
        let own = format!("Origin: http://{}\r\nX-CSRF-Token: {csrf}\r\n", self.address);
        let answer =
            self.post_to(path, &format!("{}{own}", self.signed_in()), &content.to_string());
        (status(&answer), serde_json::from_str(body(&answer)).unwrap())
    }

    fn answer(&self, held: &Value, answer: &str) -> String {
        let headers = format!(
            "{}Origin: http://{}\r\nX-CSRF-Token: {}\r\n",
            self.signed_in(),
            self.address,
            self.state()["csrf"].as_str().unwrap(),
        );
        self.post(&headers, &question(held, answer))
    }
}

fn question(held: &Value, answer: &str) -> String {
    let digest = &held["payload"]["decision"]["action_digest"];
    json!({"decision_id": held["decision_id"], "action_digest": digest, "answer": answer})
        .to_string()
}

fn send_mail(firewall: &mut McpFirewall, to: &str) -> Route {
    firewall.from_client(&call(1, "email.send", json!({"to": to})))
}

#[track_caller]
fn refused_with(route: Route, reason: &str) {
    let Route::Reply(text) = route else { panic!("let through") };
    assert!(text.contains(reason), "{text}");
}

#[test]
fn only_the_printed_address_opens_the_page() {
    let setup = balanced();
    let page = Page::open(&setup);
    let other = Page::open(&setup);
    let host = format!("Host: {}\r\n", page.address);
    let pair = |page: &Page| page.cookie.split(';').next().unwrap().to_owned();
    let (name, _) = pair(&page).split_once('=').map(|(n, v)| (n.to_owned(), v.to_owned())).unwrap();
    for path in [
        "/",
        "/dashboard.js",
        "/dashboard.css",
        "/api/state",
        "/api/agents",
        "/api/policy",
        "/api/sandbox",
        "/api/people",
        "/nothing",
    ] {
        for cookie in [
            String::new(),
            format!("Cookie: {name}=\r\n"),
            format!("Cookie: {name}={}\r\n", page.token),
            // Another run's cookie, under this one's name.
            format!("Cookie: {name}={}\r\n", pair(&other).split_once('=').unwrap().1),
        ] {
            let answer = send(page.address, &format!("GET {path} HTTP/1.1\r\n{host}{cookie}\r\n"));
            assert_eq!(status(&answer), 401, "{path} {cookie}");
            assert!(!answer.contains("csrf") && !answer.contains("<script"), "{answer}");
        }
    }
    for query in ["token=", "token", "token=0", "x=1", &format!("token={}", other.token)] {
        let answer = send(page.address, &format!("GET /?{query} HTTP/1.1\r\n{host}\r\n"));
        assert_eq!((status(&answer), header(&answer, "set-cookie")), (401, None), "{query}");
    }
    assert_eq!(status(&page.get("/")), 200);
    assert_eq!(status(&page.get("/nothing")), 404);
    assert_eq!(page.token.len(), 64);
    assert_ne!(page.token, other.token);
    for flag in ["HttpOnly", "SameSite=Strict"] {
        assert!(page.cookie.contains(flag), "{}", page.cookie);
    }
    assert!(!page.cookie.contains(&page.token), "the URL's token is also the cookie");
}

#[test]
fn every_answer_carries_the_browser_protections() {
    let setup = balanced();
    let page = Page::open(&setup);
    let unknown = send(page.address, &format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", page.address));
    let garbage = send(page.address, "GARBAGE\r\n\r\n");
    let paths = ["/", "/dashboard.js", "/dashboard.css", "/icon.svg", "/api/state", "/nothing"];
    for answer in paths.map(|path| page.get(path)).into_iter().chain([unknown, garbage]) {
        let policy = header(&answer, "content-security-policy").unwrap();
        assert!(policy.starts_with("default-src 'none'; script-src 'self'; style-src 'self';"));
        assert!(
            policy.contains("frame-ancestors 'none'") && !policy.contains("unsafe"),
            "{policy}"
        );
        assert_eq!(header(&answer, "x-content-type-options"), Some("nosniff"));
        assert_eq!(header(&answer, "cache-control"), Some("no-store"));
        assert_eq!(header(&answer, "referrer-policy"), Some("no-referrer"));
        assert!(header(&answer, "access-control-allow-origin").is_none());
    }
    // The policy forbids inline code, so there must not be any to break.
    let html = page.get("/");
    assert!(!html.contains("<style") && !html.contains("style=") && !html.contains(" onclick"));
    assert_eq!(html.matches("<script").count(), html.matches("<script src=\"/").count());
    for asset in [html, page.get("/dashboard.css")] {
        assert!(
            !asset.contains("//cdn") && !asset.contains("https://"),
            "loads something from outside"
        );
    }
}

#[test]
fn a_page_elsewhere_cannot_read_or_answer() {
    let setup = balanced();
    let mut firewall = setup.firewall();
    refused_with(send_mail(&mut firewall, "bob@corp.example"), "held for approval");
    let page = Page::open(&setup);
    let state = page.state();
    let held = &state["pending"][0];
    let text = question(held, "approve");
    let signed_in = page.signed_in();
    let own = format!("Origin: http://{}\r\n", page.address);
    let csrf = format!("X-CSRF-Token: {}\r\n", state["csrf"].as_str().unwrap());

    for (headers, expected) in [
        // The browser adds the cookie, but not what only the page knows.
        (format!("{signed_in}{own}"), 403),
        (format!("{signed_in}{own}X-CSRF-Token: \r\n"), 403),
        (format!("{signed_in}{own}X-CSRF-Token: {}\r\n", page.token), 403),
        (format!("{signed_in}{csrf}"), 403),
        (format!("{signed_in}Origin: http://evil.example\r\n{csrf}"), 403),
        (format!("{signed_in}Origin: null\r\n{csrf}"), 403),
        (format!("Host: {}\r\n{own}{csrf}", page.address), 401),
        // DNS rebinding: the right address under a foreign name.
        (format!("{}{own}{csrf}", signed_in.replace("Host: 127.0.0.1", "Host: evil.example")), 403),
    ] {
        assert_eq!(status(&page.post(&headers, &text)), expected, "{headers}");
    }
    let rebound = signed_in.replace("Host: 127.0.0.1", "Host: evil.example");
    let answer = send(page.address, &format!("GET /api/state HTTP/1.1\r\n{rebound}\r\n"));
    assert_eq!(status(&answer), 403);

    for path in ["stop", "policy/check", "policy/save", "replay", "moment"] {
        let path = format!("/api/{path}");
        assert_eq!(status(&page.post_to(&path, &format!("{signed_in}{own}"), "{}")), 403);
        assert_eq!(status(&page.post_to(&path, &format!("Host: {}\r\n", page.address), "{}")), 401);
        assert_eq!(status(&page.get(&path)), 404);
    }

    let headers = format!("{signed_in}{own}{csrf}");
    let id = held["decision_id"].as_str().unwrap();
    let digest = held["payload"]["decision"]["action_digest"].as_str().unwrap();
    for (text, expected) in [
        ("{}".to_owned(), 400),
        (text.replace("approve", "maybe"), 400),
        (text.replace('}', ",\"minutes\":999}"), 400),
        (text.replace(id, "../../approver"), 404),
        // Not the action the person was shown.
        (text.replace(digest, "0"), 404),
        (" ".repeat(5000), 413),
    ] {
        assert_eq!(status(&page.post(&headers, &text)), expected, "{text}");
    }
    assert_eq!(page.state()["pending"].as_array().unwrap().len(), 1);
    refused_with(send_mail(&mut firewall, "bob@corp.example"), "held for approval");
}

#[test]
fn invariant_15_an_approval_counts_once_and_a_denial_for_good() {
    let setup = balanced();
    let mut firewall = setup.firewall();
    let page = Page::open(&setup);
    refused_with(send_mail(&mut firewall, "bob@corp.example"), "held for approval");
    let state = page.state();
    let first = &state["pending"][0];
    let answer = page.answer(first, "approve");
    assert_eq!(status(&answer), 200, "{answer}");
    // The browser learns that it worked, not the token that makes it work.
    let id = first["decision_id"].as_str().unwrap();
    let token = std::fs::read_to_string(setup.path(&format!("approvals/{id}.token"))).unwrap();
    assert_eq!(body(&answer), r#"{"minutes":1}"#);
    assert!(!page.get("/api/state").contains(token.split('.').next().unwrap()));
    for again in ["approve", "deny"] {
        assert_eq!(status(&page.answer(first, again)), 409, "answered twice");
    }

    refused_with(send_mail(&mut firewall, "eve@corp.example"), "held for approval");
    assert!(matches!(send_mail(&mut firewall, "bob@corp.example"), Route::Forward(_)));
    let read = json!({"jsonrpc": "2.0", "id": 1, "result": {}}).to_string();
    firewall.from_server(&read);
    refused_with(send_mail(&mut firewall, "bob@corp.example"), "held for approval");

    // The same action again is a new question.
    let pending = page.state()["pending"].clone();
    let second = pending.as_array().unwrap().last().unwrap().clone();
    assert_ne!(second["decision_id"], first["decision_id"]);
    assert_eq!(
        second["payload"]["decision"]["action_digest"],
        first["payload"]["decision"]["action_digest"]
    );
    assert_eq!(status(&page.answer(&second, "deny")), 200);
    assert_eq!(status(&page.answer(&second, "approve")), 409, "a denied action was approved");
    refused_with(send_mail(&mut firewall, "bob@corp.example"), "denied-by-approver");
    refused_with(send_mail(&mut firewall, "bob@corp.example"), "denied-by-approver");

    let state = page.state();
    let kinds: Vec<_> = state["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["log"].as_str().unwrap(), e["kind"].as_str().unwrap()))
        .filter(|(_, kind)| kind.starts_with("approval"))
        .collect();
    for expected in [
        ("approver", "approval_granted"),
        ("gateway", "approval_consumed"),
        ("approver", "approval_denied"),
        ("gateway", "approval_denied"),
    ] {
        assert!(kinds.contains(&expected), "{expected:?} is missing in {kinds:?}");
    }
    assert_eq!(state["pending_total"], 1, "only the other recipient is still open");
}

fn control_log(setup: &Setup) -> Vec<Value> {
    let log = std::fs::read_to_string(setup.path("approvals/control.log")).unwrap_or_default();
    log.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
}

#[test]
fn invariant_15_a_policy_is_checked_recorded_and_then_saved() {
    let mut setup = balanced().recorded();
    let file = setup.path("team.policy");
    std::fs::write(&file, "allow a when target is \"email.read\" and not influenced;").unwrap();
    std::fs::set_permissions(&file, PermissionsExt::from_mode(0o640)).unwrap();
    setup.config.policy_file = Some("team.policy".into());
    std::fs::write(setup.path("agenttaint.json"), json!(setup.config).to_string()).unwrap();
    setup.config = Config::load(&setup.path("agenttaint.json")).unwrap();
    let mut firewall = setup.firewall();
    refused_with(send_mail(&mut firewall, "bob@corp.example"), "held for approval");
    let page = Page::open(&setup);
    let shown: Value = serde_json::from_str(body(&page.get("/api/policy"))).unwrap();
    assert_eq!((&shown["check"]["valid"], &shown["can_save"]), (&json!(true), &json!(true)));

    let wrong = json!({"text": "block x when\nnonsense;"});
    let (code, found) = page.call("/api/policy/check", &wrong);
    assert_eq!((code, &found["valid"]), (200, &json!(false)));
    assert!(found["findings"].as_str().unwrap().starts_with("2:1: "), "{found}");
    assert_eq!(page.call("/api/policy/simulate", &wrong).0, 422);
    // Finding a mistake is nothing to put on record; signing in is.
    let log = control_log(&setup);
    assert_eq!((log.len(), &log[0]["payload"]["action"]), (1, &json!("sign_in")));

    let text = "block all when operation is mcp_tool;";
    let (code, report) = page.call("/api/policy/simulate", &json!({ "text": text }));
    assert_eq!(code, 200, "{report}");
    let change = &report["changes"][0];
    assert_eq!((&change["from"], &change["to"]), (&json!("CONFIRM"), &json!("BLOCK")));

    let save = |text: &str, replaces: &Value| {
        page.call("/api/policy/save", &json!({ "text": text, "replaces": replaces }))
    };
    assert_eq!(save("block x when nonsense;", &shown["sha256"]).0, 422);
    assert_eq!(save(text, &json!("0")).0, 409, "somebody else's change was lost");
    let before = control_log(&setup).len();
    let (code, saved) = save(text, &shown["sha256"]);
    assert_eq!(code, 200, "{saved}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o640);
    let log = control_log(&setup);
    let entry = &log.last().unwrap()["payload"];
    assert_eq!((log.len(), &entry["action"]), (before + 1, &json!("save_policy")));
    assert_eq!((&entry["person"], &entry["detail"]["sha256"]), (&json!("dana"), &saved["sha256"]));
    assert_eq!(entry["detail"]["replaces"], shown["sha256"]);
    assert_eq!(save(text, &shown["sha256"]).0, 409);

    // Nothing happens that cannot be recorded.
    std::fs::rename(setup.path("approvals"), setup.path("gone")).unwrap();
    assert_eq!(save("block none when influenced;", &saved["sha256"]).0, 500);
    assert_eq!(page.call("/api/moment", &json!({"sequence": 0})).0, 500);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
}

#[test]
fn the_page_replays_while_the_gateway_works() {
    let setup = balanced().recorded();
    let mut firewall = setup.firewall();
    refused_with(send_mail(&mut firewall, "bob@corp.example"), "held for approval");
    let page = Page::open(&setup);
    let (code, moment) = page.call("/api/moment", &json!({"sequence": 0}));
    assert_eq!((code, &moment["input"]["request"]["target"]), (200, &json!("email.send")));
    assert_eq!(page.call("/api/moment", &json!({"sequence": 1})).0, 422);
    let report = page.call("/api/replay", &json!({}));
    assert_eq!((report.0, &report.1["decisions"]), (200, &json!(1)));

    // The log is ahead of the recording, or the other way round.
    refused_with(send_mail(&mut firewall, "eve@corp.example"), "held for approval");
    let recording = setup.path("recording");
    let whole = std::fs::read_to_string(&recording).unwrap();
    let last = whole.trim_end().rfind('\n').unwrap() + 1;
    for cut in [last, last + 9] {
        std::fs::write(&recording, &whole[..cut]).unwrap();
        assert_eq!(page.call("/api/replay", &json!({})).1["decisions"], 1);
        assert!(setup.replay().unwrap().check().is_err(), "a finished log has to be complete");
    }
    std::fs::write(&recording, whole).unwrap();
    assert_eq!(page.call("/api/replay", &json!({})).1["decisions"], 2);
    // Without a recording there is nothing to replay.
    let unrecorded = balanced();
    let page = Page::open(&unrecorded);
    assert_eq!(page.call("/api/replay", &json!({})).0, 409);
}

#[test]
fn invariant_13_the_page_shows_the_budgets_the_gateway_counts() {
    let office = Office::new();
    let setup = &office.setup;
    let lead = office.grant("agent", None, &["--calls", "2"]);
    let mut firewall = office.firewall(&lead);
    for _ in 0..3 {
        firewall.from_client(&call(1, "email.read", json!({})));
        firewall.close_channel("");
    }
    let page = Page::open(setup);
    let agents = || serde_json::from_str::<Value>(body(&page.get("/api/agents"))).unwrap();
    let shown = agents();
    let grant = &shown["capabilities"][0];
    assert_eq!((&grant["calls"], &grant["claims"]), (&json!(2), &json!(lead[0].claims)));
    let agent = &shown["agents"][0];
    assert_eq!((&agent["allowed"], &agent["blocked"]), (&json!(2), &json!(1)));

    assert_eq!(page.call("/api/stop", &json!({"session": SESSION})).0, 200);
    assert_eq!(agents()["stopped"], json!([SESSION]));
    refused_with(firewall.from_client(&call(1, "email.read", json!({}))), "session-stopped");
}

#[test]
fn invariant_15_everybody_does_only_what_their_role_allows() {
    let setup = balanced().recorded();
    let mut firewall = setup.firewall();
    refused_with(send_mail(&mut firewall, "bob@corp.example"), "held for approval");
    let operator = Page::open(&setup);
    let held = operator.state()["pending"][0].clone();
    let asks = [
        ("answer", "/api/answer", serde_json::from_str(&question(&held, "deny")).unwrap()),
        ("stop", "/api/stop", json!({"session": "elsewhere"})),
        ("simulate", "/api/policy/simulate", json!({"text": ""})),
        ("edit_policy", "/api/policy/save", json!({"text": "", "replaces": ""})),
        ("replay", "/api/moment", json!({"sequence": 0})),
        ("manage_people", "/api/people", json!({"name": "eve", "role": "admin"})),
    ];
    for (role, allowed) in [
        ("developer", vec!["simulate"]),
        ("auditor", vec!["replay"]),
        ("reviewer", vec!["stop", "simulate", "edit_policy", "replay"]),
        ("approver", vec!["answer", "stop"]),
        ("admin", asks.iter().map(|(right, ..)| *right).collect()),
    ] {
        let person = operator.invite(role, role);
        assert_eq!(person.state()["me"]["may"].as_array().unwrap().len(), allowed.len());
        for (right, path, content) in &asks {
            let before = control_log(&setup).len();
            let (code, answer) = person.call(path, content);
            let log = control_log(&setup);
            let last = &log.last().unwrap()["payload"];
            let is_refused = !allowed.contains(right);
            assert_eq!(code == 403, is_refused, "{role} {right}: {code} {answer}");
            if is_refused {
                assert_eq!(log.len(), before + 1, "{role} tried {right}, and nobody knows");
                assert_eq!((&last["person"], &last["action"]), (&json!(role), &json!("refused")));
                assert_eq!(last["detail"]["right"], *right);
            } else if log.len() > before {
                let by = last.get("person").or(last.get("approver")).unwrap();
                assert_eq!(by, role, "{right} is recorded under another name");
            }
        }
    }
    // The answer that got through is signed under the name of who gave it.
    let denied = control_log(&setup).into_iter().find(|e| e["event"]["kind"] == "approval_denied");
    assert_eq!(denied.unwrap()["payload"]["approver"], "approver");
}

#[test]
fn invariant_15_a_role_ends_when_it_is_changed() {
    let setup = balanced();
    let page = Page::open(&setup);
    let sam = page.invite("sam", "admin");
    assert_eq!(sam.state()["me"]["role"], "admin");
    // Another person's proof that a request came from the page is no good.
    let own = format!("Origin: http://{}\r\n", page.address);
    let csrf = format!("X-CSRF-Token: {}\r\n", page.state()["csrf"].as_str().unwrap());
    let mixed = format!("{}{own}{csrf}", sam.signed_in());
    assert_eq!(status(&sam.post_to("/api/replay", &mixed, "{}")), 403);

    for (name, role, code) in [
        ("dana", json!("auditor"), 422),
        ("SAM", json!("auditor"), 422),
        ("a b", json!("auditor"), 422),
        ("nobody", Value::Null, 404),
        ("lee", json!("owner"), 400),
    ] {
        assert_eq!(sam.call("/api/people", &json!({"name": name, "role": role})).0, code);
    }
    let demoted = page.invite("sam", "auditor");
    assert_eq!(status(&sam.get("/api/state")), 401, "the old role still works");
    assert_eq!(demoted.state()["me"]["role"], "auditor");
    let again = format!("GET /?token={} HTTP/1.1\r\nHost: {}\r\n\r\n", sam.token, sam.address);
    assert_eq!(status(&send(sam.address, &again)), 401, "the old link still works");
    // The link outlives the process, the cookie does not.
    let restarted = Page::open(&setup);
    let cookie = demoted.cookie.split(';').next().unwrap().split_once('=').unwrap().1;
    let name = restarted.cookie.split_once('=').unwrap().0;
    let old = Page { cookie: format!("{name}={cookie}"), address: restarted.address, ..demoted };
    assert_eq!(status(&old.get("/api/state")), 401);
    let sam = Page::enter(restarted.address, &old.token);
    assert_eq!(sam.state()["me"]["name"], "sam");
    let log = std::fs::read_to_string(setup.path("approvals/control.log")).unwrap();
    assert!(!log.contains(&sam.token), "the log lets everybody in who reads it");
    assert!(!sam.get("/api/state").contains("token_sha256"));

    assert_eq!(restarted.call("/api/people", &json!({"name": "sam", "role": null})).0, 200);
    assert_eq!(status(&sam.get("/api/state")), 401);
}

#[test]
fn invariant_15_nobody_acts_on_a_role_from_a_changed_log() {
    let setup = balanced();
    let page = Page::open(&setup);
    let sam = page.invite("sam", "auditor");
    let path = setup.path("approvals/control.log");
    let log = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, log.replace("auditor", "admin")).unwrap();
    // Read from the start, it does not verify, and gives nobody a role.
    let fresh = Page::try_enter(&setup, &sam.token);
    assert_eq!(fresh, 401);
    // Who is already in can look, but not act.
    std::fs::write(&path, &log[..log.len() / 2]).unwrap();
    assert!(sam.state()["chain"]["broken"].is_string());
    assert_eq!(sam.state()["me"]["may"], json!([]));
    assert_eq!(sam.call("/api/stop", &json!({"session": "s"})).0, 409);
}

#[test]
fn approvals_expire() {
    let setup = balanced();
    let mut firewall = setup.firewall();
    let page = Page::with_time(&setup, Duration::ZERO);
    refused_with(send_mail(&mut firewall, "bob@corp.example"), "held for approval");
    assert_eq!(status(&page.answer(&page.state()["pending"][0], "approve")), 200);
    refused_with(send_mail(&mut firewall, "bob@corp.example"), "expired");
}

#[test]
fn hostile_names_reach_the_page_as_data_only() {
    let setup = balanced();
    let mut firewall = setup.firewall();
    let markup = "</script><img src=x onerror=alert(1)>";
    firewall.from_client(&call(1, markup, json!({ markup: markup })));
    let page = Page::open(&setup);
    let answer = page.get("/api/state");
    assert_eq!(header(&answer, "content-type"), Some("application/json"));
    let state: Value = serde_json::from_str(body(&answer)).unwrap();
    assert_eq!(state["pending"][0]["payload"]["action"]["target"], markup);
    // The page is the same whatever is in the log, and its script has no way to
    // turn text into markup.
    assert!(!page.get("/").contains("onerror"));
    let script = ["/shared.js", "/dashboard.js", "/views.js"].map(|path| page.get(path)).concat();
    for sink in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "DOMParser",
        "srcdoc",
        "createContextualFragment",
    ] {
        assert!(!script.contains(sink), "{sink}");
    }
}

#[test]
fn tampering_shows_and_stops_approvals() {
    let setup = balanced();
    let page = Page::open(&setup);
    let empty = page.state();
    assert_eq!((&empty["chain"]["broken"], &empty["chain"]["events"]), (&Value::Null, &json!(0)));
    let mut firewall = setup.firewall();
    refused_with(send_mail(&mut firewall, "bob@corp.example"), "held for approval");
    let snapshot = |suffix: &str| {
        Path::new(&format!("{}{suffix}", setup.config.audit_log.display())).to_owned()
    };
    let files = [snapshot(""), snapshot(".head")];
    let earlier = files.clone().map(|file| std::fs::read(file).unwrap());
    refused_with(send_mail(&mut firewall, "eve@corp.example"), "held for approval");
    let state = page.state();
    assert_eq!((&state["chain"]["broken"], &state["chain"]["events"]), (&Value::Null, &json!(2)));

    // An older state of the log is valid in itself, but not to who saw more.
    for (file, bytes) in files.iter().zip(earlier) {
        std::fs::write(file, bytes).unwrap();
    }
    let broken = page.state()["chain"]["broken"].as_str().unwrap().to_owned();
    assert!(broken.contains("truncated"), "{broken}");
    let answer = page.answer(&state["pending"][0], "approve");
    assert_eq!(status(&answer), 409, "{answer}");
}

#[test]
fn long_logs_arrive_in_parts() {
    // 520 decisions, and one time that somebody signed in.
    let setup = balanced();
    let mut firewall = setup.firewall();
    for id in 0..520 {
        firewall.from_client(&call(id, "email.read", json!({})));
    }
    let page = Page::open(&setup);
    let state = page.state();
    assert_eq!((state["events"].as_array().unwrap().len(), &state["more"]), (500, &json!(true)));
    let last = state["events"][499]["n"].as_u64().unwrap();
    let rest = page.get(&format!("/api/state?after={last}"));
    let rest: Value = serde_json::from_str(body(&rest)).unwrap();
    assert_eq!((rest["events"].as_array().unwrap().len(), &rest["more"]), (21, &json!(false)));
    let none = page.get("/api/state?after=520");
    let none: Value = serde_json::from_str(body(&none)).unwrap();
    assert_eq!((none["events"].as_array().unwrap().len(), &none["more"]), (0, &json!(false)));
}

#[test]
fn every_built_in_rule_has_words() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = std::fs::read_to_string(root.join("assets/shared.js")).unwrap();
    let policy = root.join("../policy-engine/policy/agenttaint.cedar");
    let policy = std::fs::read_to_string(policy).unwrap();
    let rules: Vec<&str> =
        policy.split("@id(\"").skip(1).map(|rest| rest.split('"').next().unwrap()).collect();
    assert!(rules.len() > 10);
    for rule in rules {
        assert!(script.contains(&format!("\"{rule}\": \"")), "{rule} has no description");
    }
}

#[test]
fn a_protected_log_is_shown_as_far_as_it_opens() {
    for mode in [Mode::Encrypt, Mode::Hash] {
        let setup = balanced().recorded().protected(mode);
        let mut firewall = setup.firewall();
        for to in ["bob@corp.example", "eve@corp.example"] {
            refused_with(send_mail(&mut firewall, to), "CONFIRM");
        }
        let page = Page::open(&setup);
        let state = page.state();
        assert_eq!(state["chain"]["broken"], Value::Null, "{state}");
        let held = state["pending"].as_array().unwrap();
        assert_eq!(held.len(), 2, "{state}");
        let is_open = mode == Mode::Encrypt;
        assert_eq!(state.to_string().contains("bob@corp.example"), is_open);
        assert_eq!(held[0]["payload"].get("privacy").is_none(), is_open);
        assert!(!state.to_string().contains("sealed"));

        // Nobody approves what they cannot see, but everybody can refuse it.
        let bob = held.iter().min_by_key(|event| event["sequence"].as_u64()).unwrap();
        let eve = held.iter().max_by_key(|event| event["sequence"].as_u64()).unwrap();
        let expected = if is_open { 200 } else { 409 };
        assert_eq!(status(&page.answer(bob, "approve")), expected);
        assert_eq!(status(&page.answer(eve, "deny")), 200);
        refused_with(send_mail(&mut firewall, "eve@corp.example"), "denied-by-approver");
        let sent = send_mail(&mut firewall, "bob@corp.example");
        assert_eq!(matches!(sent, Route::Forward(_)), is_open);

        let at = json!({"sequence": bob["sequence"]});
        let (code, moment) = page.call("/api/moment", &at);
        assert_eq!(code, 200, "{moment}");

        let log_key = read_verifying_key(&setup.path("log.pub")).unwrap();
        std::fs::remove_file(setup.path("audit.keys")).unwrap();
        let approver = Approver::new(&setup.config, setup.approver_key(), log_key, "dana");
        let listener = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        assert!(Dashboard::new(&listener, &setup.config, approver, Duration::ZERO).is_err());
    }
}
