#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_audit_log::*;
use agent_os_contracts::*;
use proptest::prelude::*;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use tempfile::TempDir;

const EVENTS: u64 = 10;
const FILES: [&str; 3] = ["log", "log.head", "log.checkpoints"];

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn open(path: &Path) -> Result<AuditLog, OpenError> {
    AuditLog::open(path, key(1), 4, 0, |_| {})
}

fn write_events(log: &mut AuditLog, count: u64) {
    for index in 0..count {
        let id = format!("decision-{index}");
        let payload = json!({ "n": index, "note": "päyload" });
        log.append("s", EventKind::Decision, &payload, Some(&id), index).unwrap();
    }
}

/// The three files of a valid log, written once and copied into each test.
static VALID: LazyLock<[Vec<u8>; 3]> = LazyLock::new(|| {
    let dir = TempDir::new().unwrap();
    write_events(&mut open(&dir.path().join("log")).unwrap(), EVENTS);
    FILES.map(|name| fs::read(dir.path().join(name)).unwrap())
});

fn install(files: &[Vec<u8>; 3]) -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    for (name, bytes) in FILES.iter().zip(files) {
        fs::write(dir.path().join(name), bytes).unwrap();
    }
    let path = dir.path().join("log");
    (dir, path)
}

fn check(files: &[Vec<u8>; 3]) -> Result<VerifyReport, VerifyError> {
    let (_dir, path) = install(files);
    verify_log(&path, &key(1).verifying_key(), &[])
}

fn lines(bytes: &[u8]) -> Vec<Vec<u8>> {
    bytes.split_inclusive(|b| *b == b'\n').map(<[u8]>::to_vec).collect()
}

#[test]
fn a_log_survives_reopening_and_verifies() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    write_events(&mut open(&path).unwrap(), 3);
    let mut seen = Vec::new();
    let mut log = AuditLog::open(&path, key(1), 4, 0, |r| seen.push(r.event.sequence)).unwrap();
    assert_eq!((seen, log.next_sequence()), (vec![0, 1, 2], 3));
    write_events(&mut log, 6);
    let report = verify_log(&path, &key(1).verifying_key(), &[]).unwrap();
    assert_eq!((report.events, report.checkpoints), (9, 2));
}

#[test]
fn invariant_07_each_kind_of_tampering_is_named() {
    type Edit = fn(&mut Vec<Vec<u8>>);
    let cases: [(&str, Edit, &str); 6] = [
        (
            "modify",
            |l| {
                l[3] = String::from_utf8(l[3].clone()).unwrap().replace("\"n\":3", "\"n\":9").into()
            },
            "payload of event 3 was changed",
        ),
        ("delete", |l| _ = l.remove(4), "event 4 is missing"),
        ("reorder", |l| l.swap(2, 3), "event 2 is missing, repeated or out of order"),
        ("insert", |l| l.insert(5, l[4].clone()), "event 5 is missing, repeated or out of order"),
        ("truncate", |l| l.truncate(8), "truncated: 10 events were signed, 8 are present"),
        ("append", |l| l.push(l[9].clone()), "bytes follow the last signed event"),
    ];
    for (name, edit, message) in cases {
        let mut files = VALID.clone();
        let mut log = lines(&files[0]);
        edit(&mut log);
        files[0] = log.concat();
        let error = check(&files).unwrap_err().to_string();
        assert!(error.contains(message), "{name}: {error}");
    }
}

/// Rebuilds hashes and links the way an attacker without the key would.
fn relink(log: &[Vec<u8>]) -> Vec<u8> {
    let mut previous = GENESIS_HASH.to_owned();
    let mut out = Vec::new();
    for (sequence, line) in log.iter().enumerate() {
        let mut record: Record = serde_json::from_slice(line).unwrap();
        record.event.sequence = sequence as u64;
        record.event.previous_hash = previous;
        record.event.payload_hash = sha256_hex(record.payload.get());
        previous = sha256_hex(serde_json::to_string(&record.event).unwrap());
        out.extend(serde_json::to_vec(&record).unwrap());
        out.push(b'\n');
    }
    out
}

#[test]
fn invariant_07_a_consistently_rewritten_chain_fails_the_signature() {
    let mut log = lines(&VALID[0]);
    assert_eq!(relink(&log), VALID[0], "relinking an untouched log changes nothing");
    log.remove(9);
    log.push(log[1].clone());
    let mut files = VALID.clone();
    files[0] = relink(&log);
    // The checkpoints at 4 and 8 still match; the head does not.
    assert!(matches!(check(&files), Err(VerifyError::SealMismatch(10))));
    log.remove(2);
    log.push(log[1].clone());
    files[0] = relink(&log);
    assert!(matches!(check(&files), Err(VerifyError::SealMismatch(4))));
}

#[test]
fn invariant_07_truncation_cannot_be_covered_up() {
    let cut = lines(&VALID[0])[..8].concat();
    let checkpoint = lines(&VALID[2])[1].clone();

    // Without a head, with a checkpoint posing as one, and signed by someone else.
    let (_dir, path) = install(&[cut.clone(), Vec::new(), VALID[2].clone()]);
    let public = key(1).verifying_key();
    assert!(matches!(verify_log(&path, &public, &[]), Err(VerifyError::BadSeal(_))));
    fs::remove_file(path.with_extension("head")).unwrap();
    assert!(matches!(verify_log(&path, &public, &[]), Err(VerifyError::MissingHead)));
    let posing = [cut, checkpoint, VALID[2].clone()];
    assert!(matches!(check(&posing), Err(VerifyError::BadSeal("the head"))));

    let dir = TempDir::new().unwrap();
    let forged = dir.path().join("log");
    write_events(&mut AuditLog::open(&forged, key(2), 4, 0, |_| {}).unwrap(), 8);
    assert!(matches!(verify_log(&forged, &public, &[]), Err(VerifyError::BadSeal(_))));
}

#[test]
fn invariant_07_an_anchor_detects_rollback_of_every_file() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let public = key(1).verifying_key();
    let mut log = open(&path).unwrap();
    write_events(&mut log, 5);
    let earlier = FILES.map(|name| fs::read(dir.path().join(name)).unwrap());
    write_events(&mut log, 2);
    let anchor = log.checkpoint(0).unwrap();
    assert_eq!(verify_log(&path, &public, std::slice::from_ref(&anchor)).unwrap().anchors, 1);

    let (_dir, rolled_back) = install(&earlier);
    assert!(verify_log(&rolled_back, &public, &[]).is_ok(), "locally consistent");
    let result = verify_log(&rolled_back, &public, &[anchor]);
    assert!(matches!(result, Err(VerifyError::Truncated { sealed: 7, found: 5 })));
}

#[test]
fn an_interrupted_append_is_set_aside_and_recorded() {
    let next = lines(&VALID[0])[9].clone();
    for tail in [&next[..20], &next[..]] {
        let mut files = VALID.clone();
        files[0].extend_from_slice(tail);
        files[2].extend_from_slice(b"{\"seal\":{\"unfin");
        let (dir, path) = install(&files);
        drop(open(&path).unwrap());
        let report = verify_log(&path, &key(1).verifying_key(), &[]).unwrap();
        assert_eq!(report.events, EVENTS + 1);
        let last = String::from_utf8(lines(&fs::read(&path).unwrap()).pop().unwrap()).unwrap();
        assert!(last.contains("log_recovered") && last.contains(&sha256_hex(tail)));
        assert_eq!(fs::read(dir.path().join("log.discarded-10-0")).unwrap(), tail);
    }
}

#[test]
fn a_tampered_or_busy_log_is_not_opened() {
    let mut files = VALID.clone();
    files[0].truncate(100);
    let (_dir, path) = install(&files);
    assert!(matches!(open(&path), Err(OpenError::Tampered(VerifyError::Truncated { .. }))));
    assert_eq!(fs::read(&path).unwrap(), files[0], "evidence is left alone");

    let (_dir, path) = install(&VALID);
    fs::remove_file(&path).unwrap();
    assert!(matches!(open(&path), Err(OpenError::Tampered(_))), "deleted log recreated");

    let (_dir, path) = install(&VALID);
    let _writer = open(&path).unwrap();
    assert!(matches!(open(&path), Err(OpenError::Locked)));
}

#[test]
fn a_failed_write_stops_the_log() {
    let dir = TempDir::new().unwrap();
    let inner = dir.path().join("inner");
    fs::create_dir(&inner).unwrap();
    let mut log = open(&inner.join("log")).unwrap();
    write_events(&mut log, 1);
    fs::remove_dir_all(&inner).unwrap();
    let mut append = || log.append("s", EventKind::Decision, &json!(1), None, 0);
    assert!(append().is_err());
    fs::create_dir(&inner).unwrap();
    assert!(append().unwrap_err().to_string().contains("reopen"));
}

/// The entries in the journal of `log`.
fn journal(log: &Path) -> Vec<serde_json::Value> {
    let bytes = fs::read(log.with_extension("journal")).unwrap();
    let mut entries = Vec::new();
    let mut at = 0;
    while let Some(length) = bytes.iter().skip(at).position(|b| *b == b'\n') {
        let line = String::from_utf8(bytes[at..at + length].to_vec()).unwrap();
        // What follows may be the rest of an older one.
        let Some((_, entry)) = line.split_once(' ').filter(|(hash, e)| sha256_hex(e) == *hash)
        else {
            break;
        };
        entries.push(serde_json::from_str(entry).unwrap());
        at += (length + 1).next_multiple_of(4096);
    }
    entries
}

fn write_journal(log: &Path, entries: &[serde_json::Value]) {
    let mut bytes = Vec::new();
    for entry in entries {
        let entry = entry.to_string();
        bytes.extend(format!("{} {entry}\n", sha256_hex(&entry)).bytes());
        bytes.resize(bytes.len().next_multiple_of(4096), 0);
    }
    fs::write(log.with_extension("journal"), bytes).unwrap();
}

/// A log of ten events as it was before the last seven, as it is after them,
/// and a journal with these from before the machine was started again.
fn interrupted() -> (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<serde_json::Value>) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let read = || FILES.iter().map(|f| fs::read(dir.path().join(f)).unwrap_or_default()).collect();
    write_events(&mut open(&path).unwrap(), 3);
    let before = read();
    let mut log = open(&path).unwrap();
    write_events(&mut log, 7);
    let after = read();
    let mut entries = journal(&path);
    entries.iter_mut().for_each(|entry| entry["boot"] = json!("earlier"));
    assert_eq!(entries.len(), 7);
    (before, after, entries)
}

#[test]
fn nothing_is_lost_whatever_of_the_files_reached_the_disk() {
    let (before, after, entries) = interrupted();
    let public = key(1).verifying_key();
    let heads = [before[1].as_slice(), &after[1], b"", b"{\"seal\""];
    for cut in (before[0].len()..=after[0].len()).step_by(211).chain([after[0].len()]) {
        for (head, checkpoints) in
            heads.iter().flat_map(|head| [(head, &before[2]), (head, &after[2])])
        {
            let files = [after[0][..cut].to_vec(), head.to_vec(), checkpoints.clone()];
            let (dir, path) = install(&files);
            write_journal(&path, &entries);
            // Readers find everything before anybody repairs it.
            assert_eq!(verify_log(&path, &public, &[]).unwrap().events, 10, "{cut}");
            let mut reader = LogReader::new(&path, public);
            assert_eq!(reader.read_new(|_| {}).unwrap().events, 10);
            let mut seen = 0;
            let log = AuditLog::open(&path, key(1), 4, 0, |_| seen += 1).unwrap();
            assert_eq!((seen, log.next_sequence()), (10, 10));
            drop(log);
            for (name, bytes) in FILES.iter().zip(&after) {
                assert_eq!(&fs::read(dir.path().join(name)).unwrap(), bytes, "{name} {cut}");
            }
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3, "files were left behind");
        }
    }
}

#[test]
fn an_append_that_was_cut_off_in_the_journal_never_happened() {
    let (before, _, entries) = interrupted();
    let (_dir, path) = install(&before.try_into().unwrap());
    write_journal(&path, &entries);
    let file = path.with_extension("journal");
    let whole = fs::read(&file).unwrap();
    let last = 6 * 4096;
    let end = whole.iter().rposition(|b| *b == b'\n').unwrap();
    for at in (last..=end).step_by(97).chain([end]) {
        let mut torn = whole.clone();
        torn[at..].fill(0);
        fs::write(&file, torn).unwrap();
        let report = verify_log(&path, &key(1).verifying_key(), &[]).unwrap();
        assert_eq!((report.events, report.checkpoints), (9, 0), "cut at {at}");
    }
    assert_eq!(open(&path).unwrap().next_sequence(), 9);
    assert_eq!(verify_log(&path, &key(1).verifying_key(), &[]).unwrap().checkpoints, 2);
}

#[test]
fn invariant_07_the_journal_hides_no_tampering() {
    let (before, after, mut entries) = interrupted();
    let public = key(1).verifying_key();
    let files = |log: &[u8], head: &[u8]| [log.to_vec(), head.to_vec(), after[2].clone()];

    // What replaced the end of the log is kept.
    let garbage = [&before[0][..], b"{\"something\":\"else\"}\n"].concat();
    let (dir, path) = install(&files(&garbage, &after[1]));
    write_journal(&path, &entries);
    assert_eq!(open(&path).unwrap().next_sequence(), 11);
    let discarded = fs::read(dir.path().join("log.discarded-10-0")).unwrap();
    assert_eq!(discarded, garbage[before[0].len()..]);
    assert_eq!(verify_log(&path, &public, &[]).unwrap().events, 11);

    // Without a restart, nothing can be missing by accident.
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
    let mut current = entries.clone();
    current.iter_mut().for_each(|entry| entry["boot"] = json!(boot.trim()));
    let (_dir, path) = install(&files(&before[0], &after[1]));
    write_journal(&path, &current);
    assert!(matches!(verify_log(&path, &public, &[]), Err(VerifyError::Truncated { .. })));

    // The journal speaks only for the events it has.
    let mut changed = after[0].clone();
    let at = changed.iter().position(|b| *b == b'0').unwrap();
    changed[at] = b'1';
    for log in [&changed[..], &before[0][..before[0].len() - 1]] {
        let (_dir, path) = install(&files(log, &after[1]));
        write_journal(&path, &entries);
        assert!(verify_log(&path, &public, &[]).is_err());
        assert!(matches!(open(&path), Err(OpenError::Tampered(_))));
        assert_eq!(fs::read(&path).unwrap(), log, "evidence is left alone");
    }

    // An old one does not take anything back.
    let (dir, path) = install(&files(&after[0], &after[1]));
    write_journal(&path, &entries[..4]);
    assert_eq!(verify_log(&path, &public, &[]).unwrap().events, 10);
    assert_eq!(open(&path).unwrap().next_sequence(), 10);
    assert_eq!(fs::read(dir.path().join("log")).unwrap(), after[0]);

    // One written by somebody else proves nothing.
    let lines = entries[6]["lines"].as_str().unwrap().replace("\"n\":6", "\"n\":7");
    entries[6]["lines"] = json!(lines);
    let (_dir, path) = install(&files(&before[0], &before[1]));
    fs::remove_file(path.with_extension("checkpoints")).unwrap();
    write_journal(&path, &entries);
    assert!(verify_log(&path, &public, &[]).is_err());
    assert!(matches!(open(&path), Err(OpenError::Tampered(VerifyError::PayloadMismatch(9)))));
    assert_eq!(fs::read(&path).unwrap(), before[0]);
}

#[test]
fn a_journal_that_ran_full_still_has_what_is_not_on_disk() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let mut log = open(&path).unwrap();
    // More entries than fit, then one that does not fit at all.
    write_events(&mut log, 300);
    let long = json!({ "text": "x".repeat(3 << 20) });
    let check = |count: usize, events: u64| {
        let mut entries = journal(&path);
        // Older ones may follow, which the log is past.
        let start = usize::try_from(entries[0]["start"].as_u64().unwrap()).unwrap();
        entries.truncate(count);
        entries.iter_mut().for_each(|entry| entry["boot"] = json!("earlier"));
        let files = FILES.map(|name| fs::read(dir.path().join(name)).unwrap());
        let (_dir, copy) = install(&[files[0][..start].to_vec(), vec![], files[2].clone()]);
        write_journal(&copy, &entries);
        let report = verify_log(&copy, &key(1).verifying_key(), &[]).unwrap();
        assert_eq!(report.events, events);
        assert_eq!(open(&copy).unwrap().next_sequence(), events);
        assert_eq!(fs::read(&copy).unwrap(), files[0]);
    };
    check(300 - 256, 300);
    log.append("s", EventKind::InputObserved, &long, None, 0).unwrap();
    check(1, 301);
    write_events(&mut log, 2);
    check(2, 303);
}

#[test]
fn appends_from_many_threads_are_all_there() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let log = open(&path).unwrap();
    let mut events: Vec<AuditEvent> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|thread| {
                let mut log = &log;
                let public = key(1).verifying_key();
                let path = &path;
                scope.spawn(move || {
                    let append = |n: u64| {
                        let payload = json!({ "thread": thread, "n": n });
                        let event =
                            log.append("s", EventKind::Decision, &payload, None, n).unwrap();
                        // It can be read as soon as the append returns.
                        let events = LogReader::new(path, public).read_new(|_| {}).unwrap().events;
                        assert!(events > event.sequence);
                        event
                    };
                    (0..25).map(append).collect::<Vec<_>>()
                })
            })
            .collect();
        threads.into_iter().flat_map(|thread| thread.join().unwrap()).collect()
    });
    let anchor = log.checkpoint(0).unwrap();
    drop(log);
    events.sort_by_key(|event| event.sequence);
    let mut stored = Vec::new();
    LogReader::new(&path, key(1).verifying_key())
        .read_new(|record| stored.push(record.event.clone()))
        .unwrap();
    assert_eq!((stored.len(), &stored), (200, &events));
    let report = verify_log(&path, &key(1).verifying_key(), &[anchor]).unwrap();
    assert_eq!((report.events, report.checkpoints, report.anchors), (200, 51, 1));
}

fn claims(decision: &str, action: &str) -> ApprovalClaims {
    ApprovalClaims {
        contract_version: ContractVersion::CURRENT,
        decision_id: decision.into(),
        action_digest: action.into(),
        session_id: "s".into(),
        approver: "owner".into(),
        expires_at_ms: 100,
    }
}

fn held(id: &str, action: &str) -> PolicyDecision {
    PolicyDecision {
        contract_version: ContractVersion::CURRENT,
        decision_id: id.into(),
        verdict: Verdict::Confirm,
        reason_code: "r".into(),
        matched_rules: vec![],
        labels: BTreeMap::new(),
        evidence: vec![],
        action_digest: action.into(),
        input_digest: String::new(),
        policy_digest: String::new(),
    }
}

#[test]
fn invariant_08_approvals_bind_to_one_action_and_expire() {
    use ApprovalError::*;
    let mut ledger = ApprovalLedger::new(key(3).verifying_key());
    ledger.hold(&held("d1", "a1"), "s");
    let mut blocked = held("d2", "a1");
    blocked.verdict = Verdict::Block;
    ledger.hold(&blocked, "s");
    let sign = |c: &ApprovalClaims, seed| sign_approval(c, &key(seed)).unwrap();
    let good = sign(&claims("d1", "a1"), 3);

    let forged = sign(&claims("d1", "a1"), 4);
    let extended = {
        let (_, signature) = good.split_once('.').unwrap();
        let mut later = claims("d1", "a1");
        later.expires_at_ms = u64::MAX;
        format!("{}.{signature}", sign(&later, 3).split_once('.').unwrap().0)
    };
    for (token, action, session, now, expected) in [
        (forged.as_str(), "a1", "s", 0, Invalid),
        (&extended, "a1", "s", 0, Invalid),
        ("garbage", "a1", "s", 0, Invalid),
        (&good, "a1", "s", 100, Expired),
        (&good, "a2", "s", 0, WrongAction),
        (&good, "a1", "other", 0, WrongAction),
        (&sign(&claims("d2", "a1"), 3), "a1", "s", 0, UnknownDecision),
        (&sign(&claims("d1", "a2"), 3), "a1", "s", 0, WrongAction),
    ] {
        assert_eq!(ledger.redeem(token, action, session, now), Err(expected));
    }
    assert_eq!(ledger.held_for("a1", "s").collect::<Vec<_>>(), ["d1"]);
    assert!(ledger.redeem(&good, "a1", "s", 99).is_ok());
    assert_eq!(ledger.redeem(&good, "a1", "s", 99), Err(Spent));
    // Holding the same decision again must not revive it.
    ledger.hold(&held("d1", "a1"), "s");
    assert_eq!(ledger.redeem(&good, "a1", "s", 99), Err(Spent));
    assert_eq!(ledger.held_for("a1", "s").count(), 0);
}

proptest! {
    /// Any change to any byte of the log or its head is detected.
    #[test]
    fn invariant_07_no_byte_can_change(
        file in 0usize..2,
        at in any::<prop::sample::Index>(),
        flip in 1u8..,
    ) {
        let mut files = VALID.clone();
        let at = at.index(files[file].len());
        files[file][at] ^= flip;
        prop_assert!(check(&files).is_err(), "byte {} of {}", at, FILES[file]);
    }

    /// Any sequence of line edits either restores the original or is detected,
    /// even when the attacker recomputes the hashes.
    #[test]
    fn invariant_07_no_line_can_move(
        edits in prop::collection::vec((0u8..4, any::<prop::sample::Index>(), any::<prop::sample::Index>()), 1..4),
        fix_hashes in any::<bool>(),
    ) {
        let mut log = lines(&VALID[0]);
        for (edit, a, b) in edits {
            if log.is_empty() {
                break;
            }
            let (a, b) = (a.index(log.len()), b.index(log.len()));
            match edit {
                0 => _ = log.remove(a),
                1 => log.swap(a, b),
                2 => log.insert(a, log[b].clone()),
                _ => log.truncate(a),
            }
        }
        let mut files = VALID.clone();
        files[0] = if fix_hashes { relink(&log) } else { log.concat() };
        prop_assert_eq!(check(&files).is_ok(), files[0] == VALID[0]);
    }

    /// However tokens are presented, a decision is released at most once.
    #[test]
    fn invariant_08_each_decision_is_redeemed_at_most_once(
        attempts in prop::collection::vec((0usize..3, 0usize..3, 0u64..150), 1..30),
    ) {
        let mut ledger = ApprovalLedger::new(key(3).verifying_key());
        let ids = ["d0", "d1", "d2"];
        // d0 and d1 hold the same action.
        let actions = ["same", "same", "different"];
        for (id, action) in ids.iter().zip(actions) {
            ledger.hold(&held(id, action), "s");
        }
        let tokens: Vec<String> = ids.iter().zip(actions)
            .map(|(id, action)| sign_approval(&claims(id, action), &key(3)).unwrap())
            .collect();
        let mut used = [0; 3];
        for (token, action, now) in attempts {
            if ledger.redeem(&tokens[token], actions[action], "s", now).is_ok() {
                used[token] += 1;
                prop_assert!(now < 100 && actions[token] == actions[action]);
            }
        }
        prop_assert!(used.iter().all(|count| *count <= 1));
    }
}

#[test]
fn a_denial_is_final_and_is_not_an_approval() {
    let mut ledger = ApprovalLedger::new(key(2).verifying_key());
    ledger.hold(&held("d", "digest"), "s");
    let claims = claims("d", "digest");
    let denial = sign_denial(&claims, &key(2)).unwrap();
    let approval = sign_approval(&claims, &key(2)).unwrap();
    // Neither kind of token passes for the other.
    assert_eq!(ledger.redeem(&denial, "digest", "s", 0), Err(ApprovalError::Invalid));
    assert_eq!(ledger.deny(&approval, "digest", "s"), Err(ApprovalError::Invalid));
    let forged = sign_denial(&claims, &key(3)).unwrap();
    assert_eq!(ledger.deny(&forged, "digest", "s"), Err(ApprovalError::Invalid));
    assert_eq!(ledger.deny(&denial, "another", "s"), Err(ApprovalError::WrongAction));
    assert!(!ledger.is_denied("digest", "s"));

    ledger.deny(&denial, "digest", "s").unwrap();
    assert!(ledger.is_denied("digest", "s") && !ledger.is_denied("digest", "other"));
    assert_eq!(ledger.redeem(&approval, "digest", "s", 0), Err(ApprovalError::Spent));
}

#[test]
fn a_reader_follows_a_growing_log_and_notices_a_shorter_one() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let mut log = open(&path).unwrap();
    let mut reader = LogReader::new(&path, key(1).verifying_key());
    let mut seen = Vec::new();
    let mut read = |reader: &mut LogReader| reader.read_new(|r| seen.push(r.event.sequence));
    assert_eq!(read(&mut reader).unwrap().events, 0);
    write_events(&mut log, 5);
    let earlier = FILES.map(|name| fs::read(dir.path().join(name)).unwrap());
    assert_eq!(read(&mut reader).unwrap().events, 5);
    write_events(&mut log, 6);
    let report = read(&mut reader).unwrap();
    assert_eq!(report, verify_log(&path, &key(1).verifying_key(), &[]).unwrap());
    read(&mut reader).unwrap();
    assert_eq!(seen, (0..11).collect::<Vec<_>>());

    // A valid older copy of all files is still a rollback to this reader.
    for (name, bytes) in FILES.iter().zip(earlier) {
        fs::write(dir.path().join(name), bytes).unwrap();
    }
    assert!(matches!(reader.read_new(|_| {}), Err(VerifyError::Truncated { .. })));
}
