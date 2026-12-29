//! Clients and stored data of other versions, against this gateway.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]
#![cfg(target_os = "linux")]

mod support;

use agent_os_audit_log::{ApprovalLedger, LogReader, VerifyError, read_verifying_key, verify_log};
use agent_os_contracts::ContractVersion;
use agent_os_gateway::agents::Agents;
use agent_os_gateway::interceptors::Interceptors;
use agent_os_gateway::replay::{Replay, ReplayError};
use agent_os_gateway::workspace::{Workspace, bind};
use agent_os_gateway::{AgentsConfig, Chain, Config, ConfigError};
use agent_os_policy_engine::Preset;
use agent_os_scheduler::Limits;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use support::office::Office;
use support::*;

#[derive(Deserialize)]
struct Corpus {
    contract_version: ContractVersion,
    accepted_versions: Vec<String>,
    refused_versions: BTreeMap<String, String>,
    exchanges: Vec<Exchange>,
}

#[derive(Deserialize)]
struct Exchange {
    name: String,
    socket: String,
    send: Value,
    answer: Value,
}

fn corpus() -> Corpus {
    serde_json::from_str(include_str!("../../../conformance/fixtures/compatibility.json")).unwrap()
}

/// A gateway behind each kind of socket.
struct Sockets {
    plain: Setup,
    office: Office,
    lead: Chain,
}

impl Sockets {
    fn open() -> Self {
        let plain = Setup::with_workspace(Preset::Balanced, vec!["cat".into()]);
        let mut firewall = plain.firewall();
        see_user(firewall.gateway(), "Pay DE99GOOD");
        let firewall = Arc::new(Mutex::new(firewall));
        let (config, shared) = (&plain.config, Arc::clone(&firewall));
        let workspace = Workspace::new(config, shared, sandbox_program()).unwrap();
        let listener = bind(&plain.path("workspace.sock")).unwrap();
        std::thread::spawn(move || workspace.serve(&listener));
        let listener = bind(&plain.path("interceptors.sock")).unwrap();
        std::thread::spawn(move || Interceptors::new(firewall).serve(&listener));

        let mut setup = balanced();
        let issuer_key = Some(setup.path("issuer.key"));
        setup.config.agents = Some(AgentsConfig { issuer_key, limits: Limits::default() });
        let office = Office::in_setup(setup);
        let more = ["--operation", "agent_spawn", "--operation", "ipc_send", "--children", "9"];
        let scope = ["--resource", "lead", "--resource", "lead/*"];
        let lead = office.grant("lead", None, &[&more[..], &scope].concat());
        let firewall = Arc::new(Mutex::new(office.setup.firewall()));
        let agents = Agents::new(&office.setup.config, firewall, sandbox_program()).unwrap();
        let listener = bind(&office.setup.path("agents.sock")).unwrap();
        std::thread::spawn(move || agents.serve(&listener));
        Self { plain, office, lead }
    }

    /// The answer as it is sent, which a client of another version has to
    /// understand.
    fn ask(&self, socket: &str, mut request: Value) -> Value {
        let setup = if socket == "agents" { &self.office.setup } else { &self.plain };
        if request.get("capability").is_some() {
            request["capability"] = json!(self.lead);
        }
        let mut stream = UnixStream::connect(setup.path(&format!("{socket}.sock"))).unwrap();
        writeln!(stream, "{request}").unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        serde_json::from_str(&answer).unwrap()
    }

    fn events(&self) -> usize {
        let logs = [&self.plain, &self.office.setup].map(|s| &s.config.audit_log);
        logs.map(|log| std::fs::read_to_string(log).unwrap().lines().count()).iter().sum()
    }
}

/// `"*"` in `expected` stands for anything.
fn matches(expected: &Value, found: &Value) -> bool {
    match (expected, found) {
        (Value::String(any), _) if any == "*" => !found.is_null(),
        (Value::Object(expected), Value::Object(found)) => {
            expected.len() == found.len()
                && expected.iter().all(|(k, v)| found.get(k).is_some_and(|f| matches(v, f)))
        }
        _ => expected == found,
    }
}

#[test]
fn the_sockets_speak_as_the_corpus_says() {
    let corpus = corpus();
    assert_eq!(corpus.contract_version, ContractVersion::CURRENT);
    let sockets = Sockets::open();
    for Exchange { name, socket, send, answer } in corpus.exchanges {
        let found = sockets.ask(&socket, send);
        // Without isolation there is no sandbox to run it in.
        if found["error"].as_str().is_some_and(|e| name == "shell" && e.contains("not run")) {
            continue;
        }
        assert!(matches(&answer, &found), "{name}: {found}");
    }
}

#[test]
fn invariant_16_clients_of_this_major_version_are_served_and_others_are_not() {
    let corpus = corpus();
    let sockets = Sockets::open();
    let named = |name: &str| corpus.exchanges.iter().find(|e| e.name == name).unwrap();
    for exchange in ["decide", "write", "send"].map(named) {
        let from = |version: Option<&str>| {
            let mut request = exchange.send.clone();
            request.as_object_mut().unwrap().remove("contract_version");
            if let Some(version) = version {
                request["contract_version"] = json!(version);
            }
            sockets.ask(&exchange.socket, request)
        };
        for version in &corpus.accepted_versions {
            let found = from(Some(version));
            assert!(matches(&exchange.answer, &found), "{} {version}: {found}", exchange.name);
        }
        // Only interceptors said it before 1.8.
        let silent = from(None);
        match exchange.socket.as_str() {
            "interceptors" => assert_eq!(silent["error"], "the contract_version is missing"),
            _ => assert!(matches(&exchange.answer, &silent), "{silent}"),
        }

        let before = sockets.events();
        for (version, why) in &corpus.refused_versions {
            let found = from(Some(version));
            let error = found["error"].as_str().unwrap();
            assert!(error.contains(why), "{version}: {error}");
            // Tells a client of another version what to install.
            assert_eq!(found["contract_version"], json!(ContractVersion::CURRENT));
            assert_eq!(found.as_object().unwrap().len(), 2);
        }
        assert_eq!(sockets.events(), before, "a refused request was decided");
    }
}

/// What a gateway with contract version 1.5 left behind.
fn stored(name: &str) -> PathBuf {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/stored/1.5")).join(name)
}

#[test]
fn what_an_older_minor_version_stored_can_still_be_used() {
    let config = Config::load(&stored("agenttaint.json")).unwrap();
    let key = read_verifying_key(&stored("log.pub")).unwrap();
    assert_eq!(verify_log(&config.audit_log, &key, &[]).unwrap().events, 8);

    // An approval that was used stays used, and a held call stays held.
    let approver = read_verifying_key(&config.approver_public_key).unwrap();
    let mut ledger = ApprovalLedger::new(approver);
    let mut held = Vec::new();
    let mut reader = LogReader::new(&config.audit_log, key);
    reader
        .read_new(|record| {
            ledger.restore(record);
            let payload: Value = serde_json::from_str(record.payload.get()).unwrap();
            if payload["decision"]["verdict"] == "CONFIRM" {
                let digest = payload["decision"]["action_digest"].as_str().unwrap().to_owned();
                held.push((record.event.decision_id.clone().unwrap(), digest));
            }
        })
        .unwrap();
    let [(_, used), (waiting, open)] = &held[..] else { panic!("{held:?}") };
    assert_eq!(ledger.held_for(used, "s1").count(), 0);
    assert_eq!(ledger.held_for(open, "s1").collect::<Vec<_>>(), [waiting]);

    // Its decisions rest on the rules of that version.
    let recording = config.recording.unwrap();
    let mut replay = Replay::open(&config.audit_log, key, &recording).unwrap();
    let error = replay.check().unwrap_err();
    assert!(matches!(error, ReplayError::OtherVersion(1, _)), "{error}");
    assert!(error.to_string().contains("contract version 1.5"), "{error}");
}

#[test]
fn invariant_16_stored_data_of_another_major_version_is_refused_as_such() {
    let folder = tempfile::tempdir().unwrap();
    let log = folder.path().join("audit.jsonl");
    let key = read_verifying_key(&stored("log.pub")).unwrap();
    for part in ["", ".head", ".checkpoints"] {
        let name = format!("audit.jsonl{part}");
        let text = std::fs::read_to_string(stored(&name)).unwrap();
        let text = text.replace(r#""contract_version":"1.5""#, r#""contract_version":"2.0""#);
        std::fs::write(folder.path().join(name), text).unwrap();
    }
    let error = verify_log(&log, &key, &[]).unwrap_err();
    assert!(matches!(error, VerifyError::Version(_)), "{error}");
    assert!(error.to_string().contains("unsupported contract major version 2"), "{error}");

    // Even if it has settings that this version does not know.
    let path = folder.path().join("agenttaint.json");
    std::fs::write(&path, r#"{"version": 2, "agent": {"id": "a"}}"#).unwrap();
    let error = Config::load(&path).unwrap_err();
    assert!(matches!(error, ConfigError::Version(2)), "{error}");
}
