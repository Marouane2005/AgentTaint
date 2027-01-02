//! Protected payloads: what a reader without the keys learns, and what happens
//! with a wrong key, a new one, or a payload that somebody changed.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_audit_log::{
    AuditLog, HASHED, KeyError, Keyring, LogReader, Mode, Place, PrivacyError, Record, SigningKey,
    protection, reveal, show, unseal, verify_log,
};
use agent_os_contracts::{AuditSink, EventKind, canonical_json};
use proptest::prelude::*;
use serde_json::{Value, json, value::RawValue};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const CLEAR: &[&str] = &["tool/?", "arguments/*/kind", "verdict"];

struct Folder(TempDir);

impl Folder {
    fn new() -> Self {
        Self(TempDir::new().unwrap())
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn keys(&self, name: &str) -> Keyring {
        Keyring::create(&self.path(name)).unwrap()
    }
}

fn payload(to: &str) -> Value {
    json!({
        "tool": "email.send",
        "verdict": "confirm",
        "arguments": {
            "to": {"kind": "recipient", "value": to},
            "copy": {"kind": "recipient", "value": to},
            "amount": {"kind": "unknown", "value": 1234.5},
            "urgent": {"kind": "unknown", "value": true},
            "jane@corp.example": {"kind": "unknown", "value": null},
        },
    })
}

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

/// A log with these payloads, protected if there are keys.
fn write(path: &Path, keys: Option<(&Keyring, Mode)>, payloads: &[Value]) {
    let mut log = AuditLog::open(path, signer(), 2, 0, |_| {}).unwrap();
    for payload in payloads {
        let (sequence, kind) = (log.next_sequence(), EventKind::Decision);
        let place =
            Place { sequence, session_id: "s", kind, decision_id: Some("d"), timestamp_ms: 9 };
        let stored = keys.map(|(keys, mode)| keys.protect(mode, place, payload, CLEAR).unwrap());
        log.append("s", kind, stored.as_ref().unwrap_or(payload), Some("d"), 9).unwrap();
    }
}

fn read(path: &Path) -> Vec<Record> {
    let mut records = Vec::new();
    let mut reader = LogReader::new(path, signer().verifying_key());
    reader.read_new(|record| records.push(record.clone())).unwrap();
    records
}

fn parsed(record: &Record) -> Value {
    serde_json::from_str(record.payload.get()).unwrap()
}

fn changed(record: &Record, change: impl FnOnce(&mut Value)) -> Record {
    let mut payload = parsed(record);
    change(&mut payload);
    let payload = RawValue::from_string(canonical_json(&payload)).unwrap();
    Record { event: record.event.clone(), payload }
}

fn is_locked<T>(result: Result<T, PrivacyError>) -> bool {
    matches!(result, Err(PrivacyError::Locked { .. }))
}

fn is_damaged<T>(result: Result<T, PrivacyError>) -> bool {
    matches!(result, Err(PrivacyError::Damaged(_)))
}

#[test]
fn equal_values_have_equal_hashes_and_nothing_else_is_readable() {
    let folder = Folder::new();
    let keys = folder.keys("keys");
    for mode in [Mode::Hash, Mode::Encrypt] {
        let log = folder.path(&format!("{mode:?}.log"));
        let sent = [
            payload("jane@corp.example"),
            payload("jane@corp.example"),
            payload("eve@evil.example"),
        ];
        write(&log, Some((&keys, mode)), &sent);
        let text = fs::read_to_string(&log).unwrap();
        for hidden in ["jane@", "eve@", "1234.5", ":true"] {
            assert!(!text.contains(hidden), "{hidden} in {text}");
        }
        verify_log(&log, &signer().verifying_key(), &[]).unwrap();

        let records = read(&log);
        let [first, second, third] = [0, 1, 2].map(|at| parsed(&records[at]));
        let to = first["arguments"]["to"]["value"].as_str().unwrap();
        assert_eq!(first["tool"], "email.send");
        assert_eq!(first["arguments"]["to"]["kind"], "recipient");
        assert_eq!(to, keys.hashes("jane@corp.example")[0]);
        assert!(to.starts_with(HASHED));
        assert_eq!(first["arguments"]["copy"]["value"], to);
        assert_eq!(second["arguments"], first["arguments"]);
        assert_ne!(third["arguments"]["to"], first["arguments"]["to"]);
        // The same text does not look the same once it is encrypted.
        let is_sealed = mode == Mode::Encrypt;
        assert_eq!(first["privacy"] == second["privacy"], !is_sealed);
        assert_eq!(first["privacy"]["sealed"].is_string(), is_sealed);
        assert_eq!(protection(&records[0]).unwrap().0, mode);
        let opened = parsed(&reveal(Some(&keys), &records[0]).unwrap());
        assert_eq!(opened == sent[0], is_sealed);
        assert_eq!(opened["verdict"], "confirm");
        assert!(opened.get("privacy").is_none());
    }
}

#[test]
fn nothing_opens_without_the_right_key() {
    let folder = Folder::new();
    let (keys, wrong) = (folder.keys("keys"), folder.keys("wrong"));
    for mode in [Mode::Hash, Mode::Encrypt] {
        let log = folder.path(&format!("{mode:?}.log"));
        write(&log, Some((&keys, mode)), &[payload("jane")]);
        let record = &read(&log)[0];
        for held in [None, Some(&wrong)] {
            assert!(is_locked(reveal(held, record)));
            let (shown, error) = show(held, record);
            assert!(matches!(error, Some(PrivacyError::Locked { .. })));
            let key = keys.ids().next().unwrap();
            assert_eq!(shown["privacy"], json!({"mode": mode, "key": key}));
        }
    }
    let sealed = keys.seal(&json!({"run": 1}), &json!("secret")).unwrap();
    assert!(is_locked(unseal(None, &json!({"run": 1}), sealed.clone())));
    assert!(is_locked(unseal(Some(&wrong), &json!({"run": 1}), sealed.clone())));
    assert!(is_damaged(unseal(Some(&keys), &json!({"run": 2}), sealed.clone())));
    let (opened, key) = unseal(Some(&keys), &json!({"run": 1}), sealed).unwrap();
    assert_eq!((opened, key.as_deref()), (json!("secret"), keys.ids().next()));
}

/// The chain shows this too, but only to somebody who has the public key and
/// checks it. Whoever has the signing key can make a new chain.
#[test]
fn an_encrypted_payload_opens_only_unchanged_and_in_its_place() {
    let folder = Folder::new();
    let (keys, other) = (folder.keys("keys"), folder.keys("other"));
    let log = folder.path("log");
    write(&log, Some((&keys, Mode::Encrypt)), &[payload("jane"), payload("eve@evil.example")]);
    let records = read(&log);
    let open = |record: &Record| reveal(Some(&keys), record).map(|_| ());
    open(&records[0]).unwrap();

    let sealed = parsed(&records[1])["privacy"].clone();
    let other_id = other.ids().next().unwrap();
    let changes: [&dyn Fn(&mut Value); 7] = [
        &|p| p["verdict"] = json!("allow"),
        &|p| p["arguments"]["to"]["value"] = p["arguments"]["amount"]["value"].clone(),
        &|p| p["privacy"] = sealed.clone(),
        &|p| p["privacy"]["sealed"] = json!("AAAA"),
        &|p| p["privacy"]["sealed"] = json!(null),
        &|p| p["privacy"]["more"] = json!(1),
        &|p| p["privacy"]["mode"] = json!("none"),
    ];
    for (at, change) in changes.iter().enumerate() {
        assert!(is_damaged(open(&changed(&records[0], change))), "{at}");
    }
    let taken = changed(&records[0], |p| p["privacy"]["key"] = json!(other_id));
    let both = folder.path("both");
    let lines = ["keys", "other"].map(|name| fs::read_to_string(folder.path(name)).unwrap());
    fs::write(&both, lines.concat()).unwrap();
    assert!(is_damaged(reveal(Some(&Keyring::read(&both).unwrap()), &taken)));

    let text = parsed(&records[0])["privacy"]["sealed"].as_str().unwrap().to_owned();
    for at in (0..text.len()).step_by(7) {
        let other = if &text[at..=at] == "A" { "B" } else { "A" };
        let mut text = text.clone();
        text.replace_range(at..=at, other);
        let record = changed(&records[0], |p| p["privacy"]["sealed"] = json!(text));
        assert!(is_damaged(open(&record)), "{at}");
    }
    let mut moved = records[0].clone();
    moved.event.session_id = "other".into();
    assert!(is_damaged(open(&moved)));
    moved = records[0].clone();
    moved.event.timestamp_ms += 1;
    assert!(is_damaged(open(&moved)));
}

#[test]
fn a_new_key_leaves_the_old_ones_readable_until_they_are_removed() {
    let folder = Folder::new();
    let (file, log) = (folder.path("keys"), folder.path("log"));
    let first = Keyring::create(&file).unwrap();
    // Written before there was any protection.
    write(&log, None, &[payload("jane")]);
    write(&log, Some((&first, Mode::Encrypt)), &[payload("jane")]);
    let second = Keyring::rotate(&file).unwrap();
    assert_eq!(second.ids().next(), first.ids().next());
    write(&log, Some((&second, Mode::Encrypt)), &[payload("jane")]);
    write(&log, Some((&second, Mode::Hash)), &[payload("jane")]);
    verify_log(&log, &signer().verifying_key(), &[]).unwrap();

    let records = read(&log);
    let used: Vec<_> = records.iter().map(|r| protection(r).map(|(_, key)| key)).collect();
    let ids: Vec<_> = second.ids().map(|id| Some(id.to_owned())).collect();
    assert_eq!(used, [None, ids[0].clone(), ids[1].clone(), ids[1].clone()]);
    for record in &records[..3] {
        assert_eq!(parsed(&reveal(Some(&second), record).unwrap()), payload("jane"));
    }
    // A record in clear text needs no key.
    assert_eq!(parsed(&reveal(None, &records[0]).unwrap()), payload("jane"));
    assert!(is_locked(reveal(Some(&first), &records[2])));
    // The values are found again under every key.
    let hashes = second.hashes("jane");
    let to = |at: usize| parsed(&records[at])["arguments"]["to"]["value"].clone();
    assert_eq!([to(2), to(1)], [json!(hashes[0]), json!(hashes[1])]);
    // What was protected while the first was the newest is protected so again.
    let again = second.as_of(first.ids().next().unwrap()).unwrap();
    assert_eq!(again.hashes("jane"), first.hashes("jane"));
    assert!(second.as_of("nothing").is_none());

    let lines = fs::read_to_string(&file).unwrap();
    fs::write(&file, lines.split_once('\n').unwrap().1).unwrap();
    let rest = Keyring::read(&file).unwrap();
    assert!(is_locked(reveal(Some(&rest), &records[1])));
    reveal(Some(&rest), &records[2]).unwrap();
}

#[test]
fn a_file_that_is_not_all_keys_is_refused() {
    let folder = Folder::new();
    let file = folder.path("keys");
    Keyring::create(&file).unwrap();
    let key = fs::read_to_string(&file).unwrap();
    // It is never written over.
    assert!(matches!(Keyring::create(&file), Err(KeyError::Io { .. })));
    assert_eq!(fs::read_to_string(&file).unwrap(), key);
    assert!(matches!(Keyring::read(&folder.path("none")), Err(KeyError::Io { .. })));
    assert!(matches!(Keyring::rotate(&folder.path("none")), Err(KeyError::Io { .. })));
    let cut = &key[..40];
    for text in ["", "\n\n", "key", cut, &format!("{key}{cut}\n"), &format!("{key}{key}")] {
        fs::write(&file, text).unwrap();
        assert!(matches!(Keyring::read(&file), Err(KeyError::Malformed(_))), "{text:?}");
        assert!(matches!(Keyring::rotate(&file), Err(KeyError::Malformed(_))), "{text:?}");
        assert_eq!(fs::read_to_string(&file).unwrap(), text);
    }
    // The last line may be unfinished.
    fs::write(&file, key.trim_end()).unwrap();
    assert_eq!(Keyring::rotate(&file).unwrap().ids().count(), 2);
}

#[cfg(unix)]
#[test]
fn only_its_owner_can_read_a_new_key_file() {
    use std::os::unix::fs::PermissionsExt;
    let folder = Folder::new();
    let file = folder.path("keys");
    let mode = || fs::metadata(&file).unwrap().permissions().mode() & 0o777;
    Keyring::create(&file).unwrap();
    assert_eq!(mode(), 0o600);
    Keyring::rotate(&file).unwrap();
    assert_eq!(mode(), 0o600);
}

fn any_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        any::<String>().prop_map(Value::from),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::from),
            prop::collection::btree_map(any::<String>(), inner, 0..4).prop_map(|m| json!(m)),
        ]
    })
}

proptest! {
    #[test]
    fn whatever_is_encrypted_comes_back(value in any_json(), sequence in any::<u64>()) {
        let folder = Folder::new();
        let keys = folder.keys("keys");
        let sent = json!({"tool": "t", "value": value});
        let kind = EventKind::Decision;
        let place = Place { sequence, session_id: "s", kind, decision_id: None, timestamp_ms: 0 };
        let protect = |mode| keys.protect(mode, place, &sent, CLEAR).unwrap();
        let stored = protect(Mode::Encrypt);
        prop_assert_eq!(&stored, &protect(Mode::Encrypt));
        // Both modes keep the same readable.
        let skeleton = |mut value: Value| {
            value.as_object_mut().unwrap().remove("privacy");
            value
        };
        prop_assert_eq!(skeleton(stored.clone()), skeleton(protect(Mode::Hash)));

        let log = folder.path("log");
        write(&log, None, &[stored]);
        let mut record = read(&log).remove(0);
        record.event.sequence = sequence;
        record.event.decision_id = None;
        record.event.timestamp_ms = 0;
        prop_assert_eq!(parsed(&reveal(Some(&keys), &record).unwrap()), sent);
    }
}
