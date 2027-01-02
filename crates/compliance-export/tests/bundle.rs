#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_audit_log::{
    Anchor, AuditLog, Outside, SigningKey, VerifyError, Witness, verify_anchored,
};
use agent_os_compliance_export::{BundleError, Manifest, create, verify};
use agent_os_contracts::{AuditSink, EventKind, sha256_hex};
use ed25519_dalek::Signer;
use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

struct Office {
    dir: TempDir,
    log: SigningKey,
    approver: SigningKey,
}

impl Office {
    fn new() -> Self {
        let [log, approver] = [1, 2].map(|seed| SigningKey::from_bytes(&[seed; 32]));
        let office = Self { dir: TempDir::new().unwrap(), log, approver };
        let decision = |verdict: &str, target: &str, policy: &str| {
            json!({
                "decision": {
                    "contract_version": "1.4", "decision_id": "d", "verdict": verdict,
                    "reason_code": "a|b=c\\d\ne", "matched_rules": [], "labels": {},
                    "evidence": [], "action_digest": "", "input_digest": "",
                    "policy_digest": policy,
                },
                "action": {
                    "contract_version": "1.4", "agent_id": "helper", "session_id": "s",
                    "operation": "mcp_tool", "target": target, "arguments": {},
                },
                "approval": null,
            })
        };
        let mut log = office.open("audit.log", &office.log);
        for (n, (verdict, policy)) in
            [("ALLOW", "p1"), ("BLOCK", "p1"), ("CONFIRM", "p2")].into_iter().enumerate()
        {
            let payload = decision(verdict, "email.send", policy);
            log.append("s", EventKind::Decision, &payload, Some("d"), 100 + n as u64).unwrap();
        }
        let mut control = office.open("control.log", &office.approver);
        let refused = json!({"person": "sam", "role": "auditor", "action": "refused", "detail": {"right": "stop"}});
        control.append("", EventKind::ControlAction, &refused, None, 200).unwrap();
        office
    }

    fn open(&self, name: &str, key: &SigningKey) -> AuditLog {
        AuditLog::open(&self.path(name), key.clone(), 2, 0, |_| {}).unwrap()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn export(&self) -> Result<Manifest, BundleError> {
        let (log, control) = (self.path("audit.log"), self.path("control.log"));
        let log_key = self.log.verifying_key();
        create(&self.path("bundle"), &log, &log_key, &control, &self.approver, "dana", 300)
    }

    fn check(&self) -> Result<Manifest, BundleError> {
        let (approver, log) = (self.approver.verifying_key(), self.log.verifying_key());
        verify(&self.path("bundle"), &approver, &log)
    }

    /// Changes the manifest and signs it again, as only the approver could.
    fn restate(&self, change: impl FnOnce(&mut Value)) {
        let path = self.path("bundle/manifest.json");
        let mut manifest: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        change(&mut manifest);
        let text = manifest.to_string();
        let signed = format!("agent-os/compliance-bundle/v1\n{text}");
        let signature = hex::encode(self.approver.sign(signed.as_bytes()).to_bytes());
        fs::write(path, text).unwrap();
        fs::write(self.path("bundle/manifest.json.sig"), signature).unwrap();
    }
}

#[test]
fn a_bundle_verifies_with_only_the_public_keys() {
    let office = Office::new();
    let made = office.export().unwrap();
    // Nothing but the folder is needed.
    for name in ["audit.log", "audit.log.head", "audit.log.checkpoints", "control.log"] {
        fs::remove_file(office.path(name)).unwrap();
    }
    assert_eq!(office.check().unwrap(), made);
    let events: Vec<_> = made.contents.logs.iter().map(|log| log.events).collect();
    assert_eq!((events, made.created_by.as_str()), (vec![3, 1], "dana"));
    let first = &made.contents.policies["p1"];
    assert_eq!((first.decisions, first.first_ms, first.last_ms), (2, 100, 101));
    assert_eq!(made.contents.policies["p2"].decisions, 1);
    assert!(matches!(office.export(), Err(BundleError::Io { .. })), "a bundle was overwritten");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(office.path("bundle")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }
}

#[test]
#[cfg(target_os = "linux")]
fn a_bundle_has_what_a_power_failure_left_in_the_journal() {
    let office = Office::new();
    let files = ["audit.log", "audit.log.head"].map(|name| office.path(name));
    let before = files.clone().map(|file| fs::read(file).unwrap());
    let mut log = office.open("audit.log", &office.log);
    log.append("s", EventKind::InputObserved, &json!({}), None, 150).unwrap();
    let journal = fs::read_to_string(office.path("audit.log.journal")).unwrap();
    drop(log);
    files.iter().zip(before).for_each(|(file, bytes)| fs::write(file, bytes).unwrap());
    // As it is found once the machine was started again.
    let (_, entry) = journal.lines().next().unwrap().split_once(' ').unwrap();
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let entry = entry.replace(boot.trim(), "earlier");
    let entry = format!("{} {entry}\n", sha256_hex(&entry));
    fs::write(office.path("audit.log.journal"), entry).unwrap();
    let made = office.export().unwrap();
    assert_eq!(made.contents.logs[0].events, 4);
    assert_eq!(office.check().unwrap(), made);
}

#[test]
fn invariant_07_every_change_to_a_bundle_is_found() {
    let office = Office::new();
    office.export().unwrap();
    let names: Vec<_> =
        fs::read_dir(office.path("bundle")).unwrap().map(|entry| entry.unwrap().path()).collect();
    // The control log is too short for a checkpoint.
    assert_eq!(names.len(), 10);
    for path in names {
        let bytes = fs::read(&path).unwrap();
        for at in [0, bytes.len() / 2, bytes.len() - 2] {
            let mut changed = bytes.clone();
            changed[at] ^= 1;
            fs::write(&path, changed).unwrap();
            assert!(office.check().is_err(), "{} at {at}", path.display());
        }
        fs::remove_file(&path).unwrap();
        assert!(office.check().is_err(), "{} is gone", path.display());
        fs::write(&path, bytes).unwrap();
    }
    office.check().unwrap();
    fs::write(office.path("bundle/more.txt"), "").unwrap();
    assert!(matches!(office.check(), Err(BundleError::Extra(name)) if name == "more.txt"));
    fs::remove_file(office.path("bundle/more.txt")).unwrap();
    #[cfg(unix)]
    {
        fs::rename(office.path("bundle/audit.log"), office.path("elsewhere")).unwrap();
        std::os::unix::fs::symlink(office.path("elsewhere"), office.path("bundle/audit.log"))
            .unwrap();
        assert!(matches!(office.check(), Err(BundleError::Extra(_))));
    }
}

#[test]
fn a_signed_manifest_cannot_contradict_the_logs() {
    let office = Office::new();
    office.export().unwrap();
    office.restate(|_| ());
    office.check().unwrap();

    office.restate(|m| m["contents"]["policies"]["p1"]["decisions"] = json!(1));
    assert!(matches!(office.check(), Err(BundleError::Summary)));
    office.restate(|m| m["contents"]["policies"]["p1"]["decisions"] = json!(2));

    let path = office.path("bundle/events.cef");
    let text = fs::read_to_string(&path).unwrap().replace("act=BLOCK", "act=ALLOW");
    fs::write(&path, &text).unwrap();
    let digest = agent_os_contracts::sha256_hex(&text);
    office.restate(|m| m["files"]["events.cef"] = json!(digest));
    assert!(matches!(office.check(), Err(BundleError::Changed(name)) if name == "events.cef"));

    office.restate(|m| m["format"] = json!(2));
    assert!(matches!(office.check(), Err(BundleError::Format(2))));
}

#[test]
fn other_keys_do_not_verify() {
    let office = Office::new();
    office.export().unwrap();
    let (approver, log) = (office.approver.verifying_key(), office.log.verifying_key());
    let folder = office.path("bundle");
    assert!(matches!(verify(&folder, &log, &log), Err(BundleError::BadSignature)));
    let other = verify(&folder, &approver, &approver);
    assert!(matches!(other, Err(BundleError::Log("audit.log", VerifyError::BadSeal(_)))));
}

#[test]
fn a_log_in_use_is_copied_up_to_its_signed_end() {
    let office = Office::new();
    let mut log = fs::read(office.path("audit.log")).unwrap();
    let signed = log.clone();
    log.extend_from_slice(b"{\"event\":{\"con");
    fs::write(office.path("audit.log"), log).unwrap();
    office.export().unwrap();
    office.check().unwrap();
    assert_eq!(fs::read(office.path("bundle/audit.log")).unwrap(), signed);
}

#[test]
fn a_changed_log_is_not_exported() {
    let office = Office::new();
    let path = office.path("audit.log");
    let log = fs::read_to_string(&path).unwrap().replace("BLOCK", "ALLOW");
    fs::write(&path, log).unwrap();
    assert!(matches!(office.export(), Err(BundleError::Log("audit.log", _))));
    assert!(!office.path("bundle/manifest.json").exists());
}

#[test]
fn siem_files_tell_sign_ins_apart() {
    let office = Office::new();
    let mut control = office.open("control.log", &office.approver);
    let failed = json!({"person": null, "role": null, "action": "sign_in_failed", "detail": {"reason": "token-expired"}});
    let ended = json!({"person": "sam", "role": "auditor", "action": "sign_out", "detail": {}});
    for payload in [failed, ended] {
        control.append("", EventKind::ControlAction, &payload, None, 201).unwrap();
    }
    office.export().unwrap();
    let ecs = fs::read_to_string(office.path("bundle/events.ndjson")).unwrap();
    let events: Vec<Value> = ecs.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let (failed, ended) = (&events[4]["event"], &events[5]["event"]);
    for (event, kind, outcome, of) in
        [(failed, "alert", "failure", "start"), (ended, "event", "success", "end")]
    {
        assert_eq!((&event["kind"], &event["outcome"]), (&json!(kind), &json!(outcome)));
        assert_eq!(
            (&event["category"], &event["type"]),
            (&json!(["authentication"]), &json!([of]))
        );
    }
    assert_eq!(failed["reason"], "token-expired");
}

#[test]
fn a_new_policy_bundle_shows_as_a_change_of_the_configuration() {
    let office = Office::new();
    {
        let mut log = office.open("audit.log", &office.log);
        let payload = json!({"name": "acme", "version": 7, "policy_digest": "p2"});
        log.append("", EventKind::PolicyActivated, &payload, None, 300).unwrap();
    }
    office.export().unwrap();
    let ecs = fs::read_to_string(office.path("bundle/events.ndjson")).unwrap();
    let events: Vec<Value> = ecs.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let event = events.iter().find(|e| e["event"]["action"] == "policy_activated").unwrap();
    assert_eq!(event["event"]["category"], json!(["configuration"]));
    assert_eq!(event["agenttaint"]["policy"], "p2");
    let cef = fs::read_to_string(office.path("bundle/events.cef")).unwrap();
    assert!(cef.contains("cs2Label=target cs2=acme version 7 "), "{cef}");
}

#[test]
fn siem_files_have_every_event() {
    let office = Office::new();
    office.export().unwrap();
    let cef = fs::read_to_string(office.path("bundle/events.cef")).unwrap();
    let lines: Vec<_> = cef.lines().collect();
    assert_eq!(lines.len(), 4);
    let blocked = lines[1];
    assert!(
        blocked.starts_with(
            "CEF:0|AgentTaint|Gateway|1.10|decision|decision|8|rt=101 externalId=1 cat=audit.log \
         act=BLOCK outcome=failure reason=a|b\\=c\\\\d\\ne suid=helper cs1Label=session cs1=s \
         cs2Label=target cs2=mcp_tool email.send cs3Label=decision cs3=d cs4Label=policy cs4=p1 "
        ),
        "{blocked}"
    );
    assert!(
        lines[3].contains("|refused|refused|6|rt=200 ")
            && lines[3].contains(" suser=sam cs2Label=target cs2=stop cs5Label=eventHash ")
    );

    let ecs = fs::read_to_string(office.path("bundle/events.ndjson")).unwrap();
    let events: Vec<Value> = ecs.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let log = fs::read_to_string(office.path("bundle/audit.log")).unwrap();
    assert_eq!((events.len(), &events[1]["@timestamp"]), (4, &json!(101)));
    let event = &events[1]["event"];
    assert_eq!((&event["kind"], &event["type"]), (&json!("alert"), &json!(["denied"])));
    assert_eq!(event["original"], log.lines().nth(1).unwrap());
    assert_eq!(event["reason"], "a|b=c\\d\ne");
    assert_eq!(events[1]["agenttaint"]["policy"], "p1");
    assert_eq!(
        (&events[3]["user"]["name"], &events[3]["event"]["dataset"]),
        (&json!("sam"), &json!("agenttaint.control"))
    );
}

#[test]
fn invariant_07_a_bundle_has_the_receipts_and_hides_no_missing_checkpoint() {
    let office = Office::new();
    let witness = office.path("witness");
    fs::write(&witness, "").unwrap();
    let anchors = || -> Vec<Box<dyn Anchor>> { vec![Box::new(Witness::new(witness.clone()))] };
    let open = || {
        let (path, key) = (office.path("audit.log"), office.log.clone());
        AuditLog::open_anchored(&path, key, 2, 0, anchors(), |_| {}).unwrap()
    };
    let mut log = open();
    log.append("s", EventKind::InputObserved, &json!({}), None, 0).unwrap();
    drop(log);
    office.export().unwrap();
    office.check().unwrap();
    let outside = Outside {
        witness: Some(fs::read_to_string(&witness).unwrap()),
        authority: None,
        max_delay_ms: 0,
    };
    let copy = office.path("bundle/audit.log");
    let report = verify_anchored(&copy, &office.log.verifying_key(), &[], &outside).unwrap();
    assert_eq!((report.anchors[0].checkpoints, report.anchors[0].events), (2, 4));

    fs::remove_dir_all(office.path("bundle")).unwrap();
    let path = office.path("audit.log.checkpoints");
    let text = fs::read_to_string(&path).unwrap();
    let (_, rest) = text.split_once('\n').unwrap();
    let (_, last) = rest.split_once('\n').unwrap();
    // The checkpoint over 3 events was the first that got an anchor.
    fs::write(&path, last).unwrap();
    let error = office.export().unwrap_err();
    let missing = VerifyError::MissingCheckpoint(3).to_string();
    assert!(error.to_string().contains(&missing), "{error}");
}
