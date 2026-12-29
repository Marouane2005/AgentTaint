#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]
#![cfg(unix)]

use agent_os_audit_log::{AuditLog, SigningKey, verify_log};
use agent_os_contracts::{AuditSink, CollectionStatus, EventKind, sha256_hex};
use agent_os_log_collector::{CollectError, Copy, Received, send};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

const PROGRAM: &str = env!("CARGO_BIN_EXE_agenttaint-collector");
const FILES: [&str; 3] = ["audit.log", "audit.log.head", "audit.log.checkpoints"];

struct Machine {
    dir: TempDir,
    key: SigningKey,
}

impl Machine {
    fn new() -> Self {
        Self { dir: TempDir::new().unwrap(), key: SigningKey::from_bytes(&[5; 32]) }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn append(&self, count: u64, what: &str) {
        let log = self.path("audit.log");
        let mut log = AuditLog::open(&log, self.key.clone(), 3, 0, |_| {}).unwrap();
        for n in 0..count {
            log.append("s", EventKind::Decision, &json!({"n": n, "is": what}), None, n).unwrap();
        }
    }

    fn state(&self) -> [Vec<u8>; 3] {
        FILES.map(|name| fs::read(self.path(name)).unwrap_or_default())
    }

    fn set(&self, state: &[Vec<u8>; 3]) {
        for (name, bytes) in FILES.iter().zip(state) {
            fs::write(self.path(name), bytes).unwrap();
        }
    }

    fn copy(&self) -> Copy {
        Copy::open(&self.path("copy"), self.key.verifying_key()).unwrap()
    }

    fn sent(&self, held: u64) -> Vec<u8> {
        let mut out = Vec::new();
        send(&self.path("audit.log"), format!("{held}\n").as_bytes(), &mut out).unwrap();
        out
    }

    fn collect(&self, copy: &mut Copy) -> Result<Received, CollectError> {
        copy.receive(&self.sent(copy.held())[..])
    }

    /// The copy is a log like any other.
    fn copied(&self) -> u64 {
        let log = self.path("copy/audit.log");
        verify_log(&log, &self.key.verifying_key(), &[]).unwrap().events
    }
}

#[test]
fn a_copy_follows_the_log_and_survives_a_restart() {
    let machine = Machine::new();
    machine.append(4, "a");
    let mut copy = machine.copy();
    assert_eq!(machine.collect(&mut copy).unwrap(), Received { events: 4, new: 4 });
    machine.append(3, "b");
    assert_eq!(machine.collect(&mut copy).unwrap(), Received { events: 7, new: 3 });
    assert_eq!(machine.collect(&mut copy).unwrap(), Received { events: 7, new: 0 });
    let key = machine.key.verifying_key();
    assert!(Copy::open(&machine.path("copy"), key).is_err(), "two collectors for one copy");
    drop(copy);

    // A transfer was interrupted here, and an append over there.
    let extend = |name: &str| {
        let mut bytes = fs::read(machine.path(name)).unwrap();
        bytes.extend_from_slice(b"{\"half");
        fs::write(machine.path(name), bytes).unwrap();
    };
    extend("copy/audit.log");
    let mut copy = machine.copy();
    assert_eq!(machine.copied(), 7);
    let before = machine.state();
    extend("audit.log");
    assert_eq!(machine.collect(&mut copy).unwrap(), Received { events: 7, new: 0 });
    machine.set(&before);
    machine.append(1, "c");
    assert_eq!(machine.collect(&mut copy).unwrap(), Received { events: 8, new: 1 });
    assert_eq!(fs::read(machine.path("copy/audit.log")).unwrap(), machine.state()[0]);
    assert_eq!(machine.copied(), 8);
}

#[test]
#[cfg(target_os = "linux")]
fn a_power_failure_at_the_source_is_no_alarm() {
    let machine = Machine::new();
    machine.append(4, "a");
    let before = machine.state();
    let path = machine.path("audit.log");
    let mut log = AuditLog::open(&path, machine.key.clone(), 3, 0, |_| {}).unwrap();
    log.append("s", EventKind::Decision, &json!("last"), None, 9).unwrap();
    let mut copy = machine.copy();
    assert_eq!(machine.collect(&mut copy).unwrap(), Received { events: 5, new: 5 });
    let journal = fs::read_to_string(machine.path("audit.log.journal")).unwrap();
    drop(log);
    machine.set(&before);
    // As it is found once the machine was started again.
    let (_, entry) = journal.lines().next().unwrap().split_once(' ').unwrap();
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let entry = entry.replace(boot.trim(), "earlier");
    let entry = format!("{} {entry}\n", sha256_hex(&entry));
    fs::write(machine.path("audit.log.journal"), entry).unwrap();
    assert_eq!(machine.collect(&mut copy).unwrap(), Received { events: 5, new: 0 });
    machine.append(1, "b");
    assert_eq!(machine.collect(&mut copy).unwrap(), Received { events: 6, new: 1 });
}

#[test]
fn invariant_07_the_copy_notices_what_the_key_holder_changes() {
    let machine = Machine::new();
    machine.append(4, "a");
    let early = machine.state();
    machine.append(4, "b");
    let mut copy = machine.copy();
    machine.collect(&mut copy).unwrap();
    let good = machine.state();

    // Every one of these logs verifies on its own.
    let rewritten = |machine: &Machine, count| {
        for name in FILES {
            fs::remove_file(machine.path(name)).unwrap();
        }
        machine.append(count, "forged");
    };
    machine.set(&early);
    let rolled_back = machine.collect(&mut copy);
    assert!(matches!(rolled_back, Err(CollectError::Tampered(_))), "{rolled_back:?}");
    machine.append(4, "other");
    assert!(matches!(machine.collect(&mut copy), Err(CollectError::Tampered(_))));
    for count in [3, 8, 30] {
        rewritten(&machine, count);
        let key = machine.key.verifying_key();
        verify_log(&machine.path("audit.log"), &key, &[]).unwrap();
        let result = machine.collect(&mut copy);
        assert!(matches!(result, Err(CollectError::Tampered(_))), "{count}: {result:?}");
        assert_eq!(machine.copied(), 8, "the copy was changed");
    }
    // Nothing of that sticks.
    machine.set(&good);
    machine.append(1, "c");
    assert_eq!(machine.collect(&mut copy).unwrap(), Received { events: 9, new: 1 });
}

#[test]
fn whatever_arrives_the_copy_stays_as_it_was() {
    let machine = Machine::new();
    machine.append(5, "a");
    let mut copy = machine.copy();
    machine.collect(&mut copy).unwrap();
    let copied = || FILES.map(|name| fs::read(machine.path("copy").join(name)).unwrap());
    let before = copied();
    machine.append(5, "b");
    let sent = machine.sent(copy.held());
    for cut in (0..sent.len()).step_by(7) {
        assert!(copy.receive(&sent[..cut]).is_err(), "cut at {cut}");
        assert_eq!(copied(), before, "cut at {cut}");
    }
    for at in (0..sent.len()).step_by(11) {
        let mut changed = sent.clone();
        changed[at] ^= 1;
        assert!(copy.receive(&changed[..]).is_err(), "changed at {at}");
        assert_eq!(copied(), before, "changed at {at}");
    }
    assert_eq!(copy.receive(&sent[..]).unwrap(), Received { events: 10, new: 5 });
}

#[test]
fn a_copy_that_was_only_half_stored_still_verifies() {
    let machine = Machine::new();
    machine.append(5, "a");
    let mut copy = machine.copy();
    machine.collect(&mut copy).unwrap();
    machine.append(5, "b");
    // The checkpoints cannot be replaced, after the head was.
    let checkpoints = machine.path("copy/audit.log.checkpoints");
    let old = fs::read(&checkpoints).unwrap();
    fs::remove_file(&checkpoints).unwrap();
    fs::create_dir(&checkpoints).unwrap();
    assert!(matches!(machine.collect(&mut copy), Err(CollectError::Store(_))));
    fs::remove_dir(&checkpoints).unwrap();
    fs::write(&checkpoints, old).unwrap();
    assert_eq!(machine.copied(), 10);
    assert_eq!(machine.collect(&mut copy).unwrap(), Received { events: 10, new: 0 });
}

#[test]
fn invariant_07_an_alarm_stays_after_the_log_was_put_right() {
    let machine = Machine::new();
    machine.append(4, "a");
    let mut copy = machine.copy();
    let mut collect = |now| {
        let result = machine.collect(&mut copy);
        copy.note(&result, now).unwrap();
        let status = fs::read_to_string(machine.path("copy/status.json")).unwrap();
        serde_json::from_str::<CollectionStatus>(&status).unwrap()
    };
    let status = collect(1);
    assert_eq!((status.contact_at_ms, status.error, status.alarm), (Some(1), None, None));

    let good = machine.state();
    machine.set(&Default::default());
    fs::remove_file(machine.path("audit.log.checkpoints")).unwrap();
    fs::remove_file(machine.path("audit.log.head")).unwrap();
    machine.append(9, "forged");
    let forged = collect(2);
    assert_eq!((forged.tried_at_ms, forged.contact_at_ms), (2, Some(1)));
    let alarm = forged.alarm.unwrap();
    assert_eq!((alarm.at_ms, Some(&alarm.error)), (2, forged.error.as_ref()));

    machine.set(&good);
    let again = collect(3);
    assert_eq!((again.contact_at_ms, again.error, again.alarm), (Some(3), None, Some(alarm)));
    fs::write(machine.path("copy/status.json"), "{").unwrap();
    assert!(collect(4).alarm.is_some(), "an alarm could be hidden by breaking the file");
    fs::remove_file(machine.path("copy/status.json")).unwrap();
    assert_eq!(collect(5).alarm, None);
}

fn run(config: &Path) -> (Option<i32>, Vec<Value>) {
    let output = Command::new(PROGRAM).arg("collect").arg(config).output().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let mut lines: Vec<Value> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    lines.sort_by_key(|line| line["log"].to_string());
    (output.status.code(), lines)
}

#[test]
fn one_program_collects_from_many_machines() {
    let centre = TempDir::new().unwrap();
    let machines = [Machine::new(), Machine::new(), Machine::new()];
    let mut logs = json!({});
    for (machine, name) in machines.iter().zip(["berlin", "lagos", "osaka"]) {
        machine.append(4, name);
        fs::write(
            centre.path().join(format!("{name}.pub")),
            machine.key.verifying_key().as_bytes().map(|b| format!("{b:02x}")).concat(),
        )
        .unwrap();
        logs[name] = json!({
            "public_key": format!("{name}.pub"),
            "command": [PROGRAM, "send", machine.path("audit.log")],
        });
    }
    let config = centre.path().join("collector.json");
    let write = |logs: &Value| {
        fs::write(&config, json!({"store": "logs", "logs": logs}).to_string()).unwrap();
    };
    write(&logs);
    let (code, lines) = run(&config);
    assert_eq!(code, Some(0), "{lines:?}");
    assert_eq!(lines[2], json!({"log": "osaka", "status": "ok", "events": 4, "new": 4}));
    assert!(centre.path().join("logs/osaka/status.json").exists());

    // One is gone and one was rewritten. The third is collected all the same.
    logs["berlin"]["command"] = json!(["false"]);
    write(&logs);
    machines[2].append(1, "more");
    let (code, lines) = run(&config);
    assert_eq!((code, &lines[0]["status"]), (Some(2), &json!("failed")));
    assert_eq!(lines[2]["new"], 1);
    for name in FILES {
        fs::remove_file(machines[1].path(name)).unwrap();
    }
    machines[1].append(9, "forged");
    let (code, lines) = run(&config);
    assert_eq!((code, &lines[1]["status"]), (Some(1), &json!("tampered")), "{lines:?}");

    logs["../elsewhere"] = logs["osaka"].clone();
    write(&logs);
    assert_eq!(run(&config).0, Some(2));
}
