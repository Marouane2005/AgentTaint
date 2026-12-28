//! Signing in to the dashboard at an identity provider, over real sockets and
//! with a provider that runs inside the test.
#![cfg(unix)]
#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

mod support;

use agent_os_audit_log::{read_verifying_key, verify_log};
use agent_os_gateway::dashboard::Dashboard;
use agent_os_gateway::mcp_http::bind;
use agent_os_gateway::{Approver, Config, ConfigError};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use support::net::{body, header, send, status, with_length};
use support::provider::{CLIENT, Provider, SECRET, Signer, now};
use support::*;
use url::Url;

struct Site {
    setup: Setup,
    provider: Provider,
    address: SocketAddr,
    /// What the command prints.
    url: String,
}

/// A configuration as an operator writes it, with `changes` to its sign-in.
fn configure(setup: &Setup, issuer: &str, changes: &Value) -> Result<Config, ConfigError> {
    std::fs::write(setup.path("client.secret"), format!("{SECRET}\n")).unwrap();
    let path = setup.path("agenttaint.json");
    let mut config: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    config["sign_in"] = json!({
        "issuer": issuer, "client_id": CLIENT, "client_secret_file": "client.secret",
        "roles": {"/ops": "approver", "/audit": "auditor", "/leads": "admin"},
    });
    config["sign_in"].as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
    std::fs::write(&path, config.to_string()).unwrap();
    Config::load(&path)
}

impl Site {
    fn new() -> Self {
        Self::with(&json!({}))
    }

    fn with(changes: &Value) -> Self {
        let (mut setup, provider) = (balanced(), Provider::start());
        setup.config = configure(&setup, &provider.issuer, changes).unwrap();
        let log_key = read_verifying_key(&setup.path("log.pub")).unwrap();
        let approver = Approver::new(&setup.config, setup.approver_key(), log_key, "dana");
        let listener = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = listener.local_addr().unwrap();
        let time = Duration::from_secs(60);
        let (page, url) = Dashboard::new(&listener, &setup.config, approver, time).unwrap();
        std::thread::spawn(move || page.serve(&listener));
        provider.is("1", "sam", json!(["/everybody", "/ops"]));
        Self { setup, provider, address, url }
    }

    fn browser(&self) -> Browser {
        Browser { address: self.address, cookies: BTreeMap::new() }
    }

    /// Payloads of the approver's log, which has to verify.
    fn log(&self) -> Vec<Value> {
        let path = self.setup.path("approvals/control.log");
        let key = read_verifying_key(&self.setup.path("approver.pub")).unwrap();
        verify_log(&path, &key, &[]).unwrap();
        let log = std::fs::read_to_string(path).unwrap();
        for secret in &self.provider.conduct().secrets {
            assert!(!log.contains(secret), "{secret} is in the log");
        }
        let lines = log.lines().map(|line| serde_json::from_str::<Value>(line).unwrap());
        lines.map(|mut line| line["payload"].take()).collect()
    }

    #[track_caller]
    fn failed_with(&self, answer: &str, reason: &str) -> Value {
        assert!((400..=503).contains(&status(answer)), "{answer}");
        assert!(!answer.contains(&format!("agenttaint_{}=", self.address.port())), "{answer}");
        let last = self.log().pop().unwrap();
        assert_eq!(
            (&last["action"], &last["detail"]["reason"]),
            (&json!("sign_in_failed"), &json!(reason))
        );
        last
    }
}

/// Keeps cookies as a browser does.
struct Browser {
    address: SocketAddr,
    cookies: BTreeMap<String, String>,
}

impl Browser {
    fn head(&self) -> String {
        let cookies: Vec<_> = self.cookies.iter().map(|(n, v)| format!("{n}={v}")).collect();
        format!("Host: {}\r\nCookie: {}\r\n", self.address, cookies.join("; "))
    }

    fn get(&mut self, path: &str) -> String {
        let answer = send(self.address, &format!("GET {path} HTTP/1.1\r\n{}\r\n", self.head()));
        for line in answer.lines().take_while(|line| !line.is_empty()) {
            let Some(cookie) = line.strip_prefix("set-cookie: ") else { continue };
            let (name, value) = cookie.split(';').next().unwrap().split_once('=').unwrap();
            assert!(cookie.contains("; HttpOnly; SameSite="), "{cookie}");
            match cookie.contains("Max-Age=0") {
                true => _ = self.cookies.remove(name),
                false => _ = self.cookies.insert(name.into(), value.into()),
            }
        }
        answer
    }

    /// Goes to the provider and stops before it comes back; returns with what.
    fn go(&mut self) -> String {
        let answer = self.get("/sso/start");
        assert_eq!(status(&answer), 303, "{answer}");
        let to = Url::parse(header(&answer, "location").unwrap()).unwrap();
        let there = to.socket_addrs(|| None).unwrap().into_iter().find(|a| a.is_ipv4()).unwrap();
        let target = &to[url::Position::BeforePath..];
        let answer = send(there, &format!("GET {target} HTTP/1.1\r\nHost: {there}\r\n\r\n"));
        let back = answer.lines().find_map(|l| l.strip_prefix("Location: ")).unwrap();
        back.strip_prefix(&format!("http://{}", self.address)).unwrap().to_owned()
    }

    fn sign_in(&mut self) -> String {
        let back = self.go();
        self.get(&back)
    }

    fn state(&mut self) -> Value {
        let answer = self.get("/api/state");
        assert_eq!(status(&answer), 200, "{answer}");
        serde_json::from_str(body(&answer)).unwrap()
    }

    fn post(&self, path: &str, headers: &str, content: &Value) -> u16 {
        let head = format!("POST {path} HTTP/1.1\r\n{}{headers}", self.head());
        status(&send(self.address, &with_length(&head, &content.to_string())))
    }

    fn call(&mut self, path: &str, content: &Value) -> u16 {
        let csrf = self.state()["csrf"].as_str().unwrap().to_owned();
        let own = format!("Origin: http://{}\r\nX-CSRF-Token: {csrf}\r\n", self.address);
        self.post(path, &own, content)
    }
}

#[test]
fn invariant_15_a_group_at_the_provider_gives_a_role_that_is_on_record() {
    let site = Site::new();
    let mut sam = site.browser();
    let gate = sam.get("/");
    assert_eq!(status(&gate), 401);
    assert!(gate.contains("href=\"/sso/start\"") && !gate.contains("<script"), "{gate}");
    assert_eq!(status(&sam.get("/dashboard.css")), 200);
    for closed in ["/dashboard.js", "/views.js", "/api/state", "/api/people", "/sso/other"] {
        assert_eq!(status(&sam.get(closed)), 401, "{closed}");
    }

    let answer = sam.sign_in();
    assert_eq!((status(&answer), header(&answer, "refresh")), (200, Some("0; url=/")), "{answer}");
    assert!(answer.contains("SameSite=Strict"), "{answer}");
    let me = sam.state()["me"].clone();
    let name = me["name"].as_str().unwrap().to_owned();
    assert!(name.starts_with("sam-"), "{name}");
    assert_eq!((&me["role"], &me["may"]), (&json!("approver"), &json!(["answer", "stop"])));

    let log = site.log();
    let [change, entry] = log.as_slice() else { panic!("{log:?}") };
    assert_eq!((&change["name"], &change["role"]), (&json!(name), &json!("approver")));
    assert_eq!(change["person"], "identity-provider");
    assert_eq!((&entry["action"], &entry["person"]), (&json!("sign_in"), &json!(name)));
    let detail = json!({
        "issuer": site.provider.issuer, "subject": "1", "groups": ["/ops"], "minutes": 480,
    });
    assert_eq!(entry["detail"], detail);

    // The role holds like any other, and what is done has the person's name.
    assert_eq!(sam.call("/api/stop", &json!({"session": "s"})), 200);
    assert_eq!(site.log().last().unwrap()["approver"], json!(name));
    assert_eq!(sam.call("/api/people", &json!({"name": "eve", "role": "admin"})), 403);
    // Nothing is recorded twice for somebody who is known, whatever their name is now.
    site.provider.is("1", "sam.renamed", json!("/ops"));
    let mut elsewhere = site.browser();
    assert_eq!(status(&elsewhere.sign_in()), 200);
    assert_eq!(elsewhere.state()["me"]["name"], json!(name));
    let changes = |log: Vec<Value>| log.iter().filter(|e| e.get("token_sha256").is_some()).count();
    assert_eq!(changes(site.log()), 1);
    assert_eq!(status(&sam.get("/api/state")), 200);

    // Links go on as before.
    let mut dana = site.browser();
    let link = site.url.split_once(&site.address.to_string()).unwrap().1;
    assert_eq!(status(&dana.get(link)), 303);
    assert_eq!(dana.state()["me"]["role"], "admin");
    assert_eq!(dana.call("/api/people", &json!({"name": "lee", "role": "auditor"})), 200);
}

#[test]
fn invariant_15_a_token_that_is_not_right_lets_nobody_in() {
    let site = Site::new();
    let someone = json!({"sub": "1", "groups": ["/leads"]});
    let forger = Signer::new("first");
    for (claims, head, signer, reason) in [
        (json!({}), json!({}), Some(forger), "signature-invalid"),
        (json!({}), json!({}), Some(Signer::new("second")), "key-unknown"),
        (json!({}), json!({"kid": null}), None, "key-unknown"),
        (json!({}), json!({"alg": "none"}), None, "algorithm-not-allowed"),
        (json!({}), json!({"alg": "HS256"}), None, "algorithm-not-allowed"),
        (json!({}), json!({"alg": "RS256"}), None, "algorithm-not-allowed"),
        (json!({"iss": "http://localhost/realm"}), json!({}), None, "issuer-wrong"),
        (json!({"aud": "somebody else"}), json!({}), None, "audience-wrong"),
        (json!({"exp": now() - 3600}), json!({}), None, "token-expired"),
        (json!({"nbf": now() + 3600}), json!({}), None, "token-not-yet-valid"),
        (json!({"nonce": "of another attempt"}), json!({}), None, "nonce-mismatch"),
        (json!({"nonce": null}), json!({}), None, "nonce-mismatch"),
        (json!({"sub": null}), json!({}), None, "token-malformed"),
    ] {
        let own = {
            let mut conduct = site.provider.conduct();
            conduct.claims = someone.clone();
            conduct.claims.as_object_mut().unwrap().extend(claims.as_object().unwrap().clone());
            conduct.header = head;
            let own = conduct.signer.clone();
            conduct.signer = signer.unwrap_or(own.clone());
            own
        };
        let mut browser = site.browser();
        let answer = browser.sign_in();
        assert_eq!(status(&answer), 401, "{reason}");
        let entry = site.failed_with(&answer, reason);
        assert_eq!((&entry["person"], &entry["role"]), (&Value::Null, &Value::Null));
        assert!(browser.cookies.is_empty(), "{:?}", browser.cookies);
        assert_eq!(status(&browser.get("/api/state")), 401);
        site.provider.conduct().signer = own;
    }
    assert!(site.log().iter().all(|entry| entry["action"] == "sign_in_failed"));
}

#[test]
fn invariant_15_only_the_browser_that_asked_gets_in_and_only_once() {
    let site = Site::new();
    // Somebody else's attempt, sent to a browser that began none or its own.
    let mut mallory = site.browser();
    let back = mallory.go();
    let mut victim = site.browser();
    site.failed_with(&victim.get(&back), "state-mismatch");
    victim.go();
    site.failed_with(&victim.get(&back), "state-mismatch");
    site.failed_with(&victim.get("/sso/callback"), "state-mismatch");
    site.failed_with(&victim.get("/sso/callback?code=x&state="), "state-mismatch");

    let mut sam = site.browser();
    let back = sam.go();
    let cookies = sam.cookies.clone();
    assert_eq!(status(&sam.get(&back)), 200);
    let mut again = Browser { address: site.address, cookies };
    site.failed_with(&again.get(&back), "sign-in-expired");
    assert_eq!(status(&again.get("/api/state")), 401);

    let without_code = json!({"error": "access_denied", "code": null});
    for (back, reason) in [
        (without_code, "provider-refused"),
        (json!({"code": "guessed"}), "provider-refused"),
        (json!({"iss": "https://other.example"}), "issuer-wrong"),
    ] {
        site.provider.conduct().back = back;
        site.failed_with(&site.browser().sign_in(), reason);
    }
}

#[test]
fn invariant_15_keys_change_at_once_in_both_directions() {
    let site = Site::new();
    let old = site.provider.conduct().signer.clone();
    let new = Signer::new("second");
    {
        let mut conduct = site.provider.conduct();
        conduct.published.push(new.clone());
        conduct.signer = new.clone();
    }
    assert_eq!(status(&site.browser().sign_in()), 200);
    site.provider.conduct().published = vec![new];
    assert_eq!(status(&site.browser().sign_in()), 200);
    site.provider.conduct().signer = old;
    site.failed_with(&site.browser().sign_in(), "key-unknown");
}

#[test]
fn invariant_15_roles_follow_the_groups() {
    let site = Site::new();
    for groups in
        [json!(["/everybody"]), json!([]), json!(null), json!({"/ops": 1}), json!([["/ops"]])]
    {
        site.provider.is("2", "eve", groups);
        let answer = site.browser().sign_in();
        assert_eq!(status(&answer), 403);
        let entry = site.failed_with(&answer, "no-role");
        assert_eq!(entry["detail"]["subject"], "2");
    }
    assert!(site.log().iter().all(|e| e.get("token_sha256").is_none()), "nothing changed");

    let mut first = site.browser();
    assert_eq!(status(&first.sign_in()), 403);
    site.provider.is("1", "sam", json!(["/ops"]));
    assert_eq!(status(&first.sign_in()), 200);
    // The first role in the table counts, and a new one ends older sessions.
    site.provider.is("1", "sam", json!(["/audit", "/ops", "/leads"]));
    let mut second = site.browser();
    assert_eq!(status(&second.sign_in()), 200);
    assert_eq!(second.state()["me"]["role"], "admin");
    assert_eq!(status(&first.get("/api/state")), 401, "the old role still works");

    // An administrator can end the sessions, but not overrule the groups.
    let name = second.state()["me"]["name"].as_str().unwrap().to_owned();
    let people: Value = serde_json::from_str(body(&second.get("/api/people"))).unwrap();
    assert_eq!(people["people"][1]["has_account"], true);
    assert!(!second.get("/api/state").contains("account_sha256"));
    let mut dana = site.browser();
    dana.get(site.url.split_once(&site.address.to_string()).unwrap().1);
    assert_eq!(dana.call("/api/people", &json!({"name": name, "role": "auditor"})), 409);
    assert_eq!(dana.call("/api/people", &json!({"name": name, "role": null})), 200);
    assert_eq!(status(&second.get("/api/state")), 401);
    assert_eq!(status(&second.sign_in()), 200);

    // Without a group, the role is taken back wherever the person is signed in.
    site.provider.is("1", "sam", json!([]));
    assert_eq!(status(&site.browser().sign_in()), 403);
    assert_eq!(status(&second.get("/api/state")), 401);
    let log = site.log();
    let last = log.iter().rev().find(|e| e.get("token_sha256").is_some()).unwrap();
    assert_eq!((&last["name"], &last["role"]), (&json!(name), &Value::Null));
}

#[test]
fn invariant_15_nobody_can_take_the_name_of_somebody_else() {
    let site = Site::new();
    let mut names = Vec::new();
    for (subject, name) in [
        ("1", "dana"),
        ("2", "dana"),
        ("3", "identity-provider"),
        ("4", "</script><img src=x>\r\n\u{202e}"),
        ("5", ""),
        ("6", &"long".repeat(100)),
    ] {
        site.provider.is(subject, name, json!(["/ops"]));
        let mut browser = site.browser();
        assert_eq!(status(&browser.sign_in()), 200, "{name}");
        let name = browser.state()["me"]["name"].as_str().unwrap().to_owned();
        assert!(name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
        names.push(name);
    }
    names.extend(["dana".to_owned(), "identity-provider".to_owned()]);
    names.sort();
    names.dedup();
    assert_eq!(names.len(), 8, "{names:?}");

    // Somebody was given the name that an account would have.
    site.provider.is("7", "lee", json!(["/ops"]));
    let mut lee = site.browser();
    lee.sign_in();
    let name = lee.state()["me"]["name"].as_str().unwrap().to_owned();
    let mut dana = site.browser();
    dana.get(site.url.split_once(&site.address.to_string()).unwrap().1);
    assert_eq!(
        dana.call("/api/people", &json!({"name": "identity-provider", "role": "admin"})),
        422
    );
    assert_eq!(dana.call("/api/people", &json!({"name": name, "role": null})), 200);
    assert_eq!(dana.call("/api/people", &json!({"name": name, "role": "auditor"})), 200);
    site.failed_with(&lee.sign_in(), "name-taken");
}

#[test]
fn invariant_15_signing_out_ends_the_session_and_needs_proof_that_the_page_asked() {
    let site = Site::new();
    let (mut sam, mut other) = (site.browser(), site.browser());
    assert_eq!((status(&sam.sign_in()), status(&other.sign_in())), (200, 200));
    let csrf = |browser: &mut Browser| browser.state()["csrf"].as_str().unwrap().to_owned();
    let (own, theirs) = (csrf(&mut sam), csrf(&mut other));
    let origin = format!("Origin: http://{}\r\n", site.address);
    for headers in [
        String::new(),
        origin.clone(),
        format!("X-CSRF-Token: {own}\r\n"),
        format!("{origin}X-CSRF-Token: \r\n"),
        // Of the same person, but of another session.
        format!("{origin}X-CSRF-Token: {theirs}\r\n"),
        format!("Origin: {}\r\nX-CSRF-Token: {own}\r\n", site.provider.issuer),
    ] {
        for path in ["/api/sign-out", "/api/stop"] {
            assert_eq!(sam.post(path, &headers, &json!({"session": "s"})), 403, "{headers}");
        }
    }
    assert_eq!(status(&sam.get("/api/sign-out")), 404);
    assert_eq!(status(&sam.get("/api/state")), 200, "signed out by somebody else");

    let name = sam.state()["me"]["name"].clone();
    assert_eq!(sam.call("/api/sign-out", &json!({})), 200);
    // The browser still sends the cookie here, and it is worth nothing.
    assert!(!sam.cookies.is_empty());
    assert_eq!(status(&sam.get("/api/state")), 401);
    let last = site.log().pop().unwrap();
    assert_eq!((&last["action"], &last["person"]), (&json!("sign_out"), &name));
    assert_eq!(status(&other.get("/api/state")), 200);
    // It ends even if that cannot be recorded, unlike anything that is done here.
    std::fs::rename(site.setup.path("approvals"), site.setup.path("gone")).unwrap();
    assert_eq!(other.call("/api/sign-out", &json!({})), 500);
    assert_eq!(status(&other.get("/api/state")), 401);
    let mut late = site.browser();
    assert_eq!(status(&late.sign_in()), 500);
    assert_eq!(status(&late.get("/api/state")), 401, "somebody is in without a record");
}

#[test]
fn links_can_be_turned_off() {
    let site = Site::with(&json!({"links": false}));
    assert_eq!(site.url, format!("http://{}/", site.address));
    for query in ["token=", "token=0", "x=1"] {
        assert_eq!(status(&site.browser().get(&format!("/?{query}"))), 401);
    }
    site.provider.is("1", "sam", json!(["/leads"]));
    let mut sam = site.browser();
    assert_eq!(status(&sam.sign_in()), 200);
    let people: Value = serde_json::from_str(body(&sam.get("/api/people"))).unwrap();
    assert_eq!(people["links"], false);
    assert_eq!(sam.call("/api/people", &json!({"name": "lee", "role": "auditor"})), 409);
}

#[test]
fn a_provider_that_is_away_or_unsafe_changes_nothing_for_links() {
    let site = Site::new();
    for (document, reason) in [
        (json!({"issuer": "https://other.example"}), "issuer-wrong"),
        (json!({"token_endpoint": "http://id.example/token"}), "provider-malformed"),
        (json!({"jwks_uri": "file:///etc/passwd"}), "provider-malformed"),
        (json!({"authorization_endpoint": "javascript:alert(1)"}), "provider-malformed"),
        (json!({"jwks_uri": null}), "provider-malformed"),
    ] {
        site.provider.conduct().document = document;
        site.failed_with(&site.browser().get("/sso/start"), reason);
    }
    site.provider.conduct().document =
        json!({"jwks_uri": format!("{}/nothing", site.provider.issuer)});
    site.failed_with(&site.browser().sign_in(), "provider-unreachable");

    // A page that sends browsers here again and again does not fill the log.
    let before = site.log().len();
    let answers: Vec<_> =
        (0..30).map(|_| status(&site.browser().get("/sso/callback?state=x"))).collect();
    assert_eq!(answers.last(), Some(&503));
    assert!(site.log().len() - before <= 20, "all of it is recorded");
    let link = site.url.split_once(&site.address.to_string()).unwrap().1;
    assert_eq!(status(&site.browser().get(link)), 303);
}

#[test]
fn invariant_02_a_configuration_that_would_leak_or_let_in_everybody_is_refused() {
    let setup = Setup::with_workspace(agent_os_policy_engine::Preset::Balanced, Vec::new());
    let load = |issuer: &str, changes: &Value| configure(&setup, issuer, changes);
    for issuer in ["https://id.example", "https://id.example/realms/a", "http://127.0.0.1:8080"] {
        assert!(load(issuer, &json!({})).is_ok(), "{issuer}");
    }
    for issuer in [
        "http://id.example",
        "http://localhost.example",
        "https://user@id.example",
        "https://id.example/?a",
        "https://id.example/#a",
        "id.example",
        "",
    ] {
        assert!(matches!(load(issuer, &json!({})), Err(ConfigError::Issuer(_))), "{issuer}");
    }
    for changes in [
        json!({"roles": {"/ops": "owner"}}),
        json!({"roles": null}),
        json!({"session_minutes": 0}),
        json!({"verify": false}),
    ] {
        let loaded = load("https://id.example", &changes);
        assert!(matches!(loaded, Err(ConfigError::Syntax { .. })), "{changes}");
    }
    let exposed = json!({"client_secret_file": "workspace/client.secret"});
    assert!(matches!(load("https://id.example", &exposed), Err(ConfigError::Exposed(_))));

    // An empty secret is a mistake, not a client without one.
    let config = load("https://id.example", &json!({})).unwrap();
    std::fs::write(setup.path("client.secret"), "\n").unwrap();
    let listener = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let log_key = read_verifying_key(Path::new(&setup.path("log.pub"))).unwrap();
    let approver = Approver::new(&config, setup.approver_key(), log_key, "dana");
    assert!(Dashboard::new(&listener, &config, approver, Duration::ZERO).is_err());
}
