//! What anchors find out about somebody who has the log key.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_audit_log::*;
use agent_os_contracts::*;
use proptest::prelude::*;
use serde_json::json;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use tempfile::TempDir;

const MINUTE: u64 = 60_000;
const FILES: [&str; 4] = ["log", "log.head", "log.checkpoints", "log.anchors"];

fn key() -> SigningKey {
    SigningKey::from_bytes(&[1; 32])
}

/// A log, and the file of its witness.
struct Office {
    dir: TempDir,
}

impl Office {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("witness"), "").unwrap();
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn text(&self, name: &str) -> String {
        fs::read_to_string(self.path(name)).unwrap()
    }

    fn open_with(&self, anchors: Vec<Box<dyn Anchor>>) -> Result<AuditLog, OpenError> {
        AuditLog::open_anchored(&self.path("log"), key(), 4, 0, anchors, |_| {})
    }

    fn open(&self) -> Result<AuditLog, OpenError> {
        self.open_with(vec![Box::new(Witness::new(self.path("witness")))])
    }

    fn check(&self) -> Result<AnchorReport, VerifyError> {
        let witness = Some(self.text("witness"));
        let outside = Outside { witness, authority: None, max_delay_ms: 0 };
        verify_anchored(&self.path("log"), &key().verifying_key(), &[], &outside)
    }

    fn keep(&self) -> [Option<Vec<u8>>; 4] {
        FILES.map(|name| fs::read(self.path(name)).ok())
    }

    fn put_back(&self, files: &[Option<Vec<u8>>; 4]) {
        for (name, bytes) in FILES.iter().zip(files) {
            match bytes {
                Some(bytes) => fs::write(self.path(name), bytes).unwrap(),
                None => _ = fs::remove_file(self.path(name)),
            }
        }
    }

    /// Removes the lines of a file that `is_gone` picks by their number.
    fn drop_lines(&self, name: &str, is_gone: impl Fn(usize) -> bool) {
        let text = self.text(name);
        let kept = text.split_inclusive('\n').enumerate().filter(|(at, _)| !is_gone(*at));
        fs::write(self.path(name), kept.map(|(_, line)| line).collect::<String>()).unwrap();
    }
}

fn write(log: &mut AuditLog, note: &str, count: u64) {
    for _ in 0..count {
        log.append("s", EventKind::Decision, &json!({ "note": note }), None, 0).unwrap();
    }
}

fn sizes(receipts: &str) -> Vec<u64> {
    parse_receipts(receipts).unwrap().iter().map(|receipt| receipt.size).collect()
}

#[test]
fn a_witness_gets_every_checkpoint() {
    let office = Office::new();
    write(&mut office.open().unwrap(), "a", 10);
    assert_eq!(office.text("witness"), office.text("log.checkpoints"));
    assert_eq!(sizes(&office.text("log.anchors")), [4, 8]);
    let covered = |checkpoints, events| Coverage {
        anchor: Witness::NAME,
        checkpoints,
        events,
        stamped: None,
    };
    let report = office.check().unwrap();
    assert_eq!((report.log.events, report.anchors), (10, vec![covered(2, 8)]));
    // The next start anchors what the last run left, and only once.
    for _ in 0..2 {
        drop(office.open().unwrap());
        assert_eq!(office.check().unwrap().anchors, [covered(3, 10)]);
    }
    // Without the witness's file, the receipts are not taken for proof.
    let nothing = Outside { witness: None, authority: None, max_delay_ms: 0 };
    let report = verify_anchored(&office.path("log"), &key().verifying_key(), &[], &nothing);
    assert_eq!(report.unwrap().unchecked, ["witness".to_owned()].into());
}

#[test]
fn invariant_07_the_log_key_does_not_help_against_a_witness() {
    let office = Office::new();
    let mut log = office.open().unwrap();
    write(&mut log, "a", 5);
    let earlier = office.keep();
    write(&mut log, "a", 5);
    drop(log);
    let intact = office.keep();
    office.check().unwrap();
    let plain = || verify_log(&office.path("log"), &key().verifying_key(), &[]);

    // Back to an earlier state of every file.
    office.put_back(&earlier);
    plain().unwrap();
    assert!(matches!(office.check(), Err(VerifyError::Truncated { sealed: 8, found: 5 })));
    // The same, and then on with something else, until it is long enough.
    for (more, expected) in [(2, "log was truncated: 8"), (5, "the first 8 events are not")] {
        office.put_back(&earlier);
        let mut log = office.open_with(Vec::new()).unwrap();
        write(&mut log, "b", more);
        drop(log);
        plain().unwrap();
        let error = office.check().unwrap_err().to_string();
        assert!(error.contains(expected), "{error}");
    }
    // Written anew from the start, with receipts for it.
    office.put_back(&[None, None, None, None]);
    let elsewhere = office.path("elsewhere");
    fs::write(&elsewhere, "").unwrap();
    let mut log = office.open_with(vec![Box::new(Witness::new(elsewhere))]).unwrap();
    write(&mut log, "b", 10);
    drop(log);
    plain().unwrap();
    assert!(matches!(office.check(), Err(VerifyError::SealMismatch(4))));

    // A checkpoint that is gone, with and without its receipt.
    office.put_back(&intact);
    office.drop_lines("log.checkpoints", |at| at == 0);
    assert!(matches!(plain(), Err(VerifyError::MissingCheckpoint(4))));
    office.drop_lines("log.anchors", |at| at == 0);
    plain().unwrap();
    assert!(matches!(office.check(), Err(VerifyError::MissingCheckpoint(4))));
    assert!(matches!(office.open(), Err(OpenError::Tampered(VerifyError::MissingCheckpoint(4)))));
    // One that the witness never got.
    office.put_back(&intact);
    let witness = office.text("witness");
    office.drop_lines("witness", |at| at == 1);
    assert!(matches!(office.check(), Err(VerifyError::NotWitnessed(8))));
    office.drop_lines("log.anchors", |at| at == 1);
    assert!(matches!(
        office.check(),
        Err(VerifyError::NotAnchored { anchor: Witness::NAME, size: 8 })
    ));
    office.drop_lines("witness", |_| true);
    office.drop_lines("log.anchors", |_| true);
    assert!(matches!(office.check(), Err(VerifyError::NothingAnchored(Witness::NAME))));
    // Somebody else's witness.
    office.put_back(&intact);
    fs::write(office.path("witness"), witness.replace("\"signature\":\"", "\"signature\":\"00"))
        .unwrap();
    assert!(matches!(office.check(), Err(VerifyError::BadSeal(_))));
}

/// The local files can agree with each other after this, so that only the
/// anchors stand in the way of a gateway that goes on with them.
#[test]
fn invariant_07_a_log_that_is_behind_its_witness_is_not_opened() {
    let office = Office::new();
    let mut log = office.open().unwrap();
    write(&mut log, "a", 5);
    let earlier = office.keep();
    write(&mut log, "a", 5);
    drop(log);
    let intact = office.keep();
    let witness = office.text("witness");
    for (files, found) in [(&earlier, 5), (&[None, None, None, None], 0)] {
        office.put_back(files);
        match office.open() {
            Err(OpenError::Tampered(VerifyError::Truncated { sealed: 8, found: at })) => {
                assert_eq!(at, found);
            }
            other => panic!("{:?}", other.err()),
        }
        assert_eq!(office.text("witness"), witness);
    }
    office.put_back(&intact);
    // A witness that was exchanged or taken away.
    fs::write(office.path("witness"), "").unwrap();
    let result = office.open();
    assert!(matches!(result, Err(OpenError::Tampered(VerifyError::NotWitnessed(4)))));
    fs::remove_file(office.path("witness")).unwrap();
    assert!(matches!(office.open(), Err(OpenError::Io(e)) if e.to_string().contains("witness")));
    assert!(!office.path("witness").exists(), "a witness was made up");
    fs::write(office.path("witness"), witness).unwrap();
    office.open().unwrap();
}

/// Fails as long as it is told to, and counts how often it was asked.
struct Unreliable(Arc<AtomicBool>, Arc<AtomicUsize>);

impl Anchor for Unreliable {
    fn name(&self) -> &'static str {
        "unreliable"
    }
    fn submit(&mut self, _checkpoint: &str, _now_ms: u64) -> io::Result<Option<String>> {
        self.1.fetch_add(1, Ordering::SeqCst);
        match self.0.load(Ordering::SeqCst) {
            true => Err(io::Error::other("not reachable")),
            false => Ok(Some("proof".into())),
        }
    }
}

#[test]
fn invariant_02_nothing_is_added_while_a_checkpoint_has_no_anchor() {
    let office = Office::new();
    let (is_down, asked) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
    let anchors = || -> Vec<Box<dyn Anchor>> {
        let unreliable = Unreliable(Arc::clone(&is_down), Arc::clone(&asked));
        vec![Box::new(Witness::new(office.path("witness"))), Box::new(unreliable)]
    };
    let mut log = office.open_with(anchors()).unwrap();
    write(&mut log, "a", 3);
    is_down.store(true, Ordering::SeqCst);
    let append = |log: &mut AuditLog, now| {
        log.append("s", EventKind::Decision, &json!({}), None, now).map_err(|e| e.to_string())
    };
    // The event is there, but whoever asked for it is told that it failed.
    let error = append(&mut log, 100).unwrap_err();
    assert!(error.contains("unreliable") && error.contains("not reachable"), "{error}");
    assert_eq!((log.next_sequence(), asked.load(Ordering::SeqCst)), (4, 1));
    let before = office.keep();
    // For a while it is not even asked again.
    for (now, times) in [(101, 1), (5_099, 1), (5_100, 2), (5_101, 2)] {
        assert!(append(&mut log, now).is_err());
        assert_eq!(asked.load(Ordering::SeqCst), times);
    }
    assert!(log.checkpoint(5_102).is_err());
    assert!(office.keep() == before, "something was written");
    // Nor does a restart get around it, even with something to recover.
    drop(log);
    let mut tail = fs::OpenOptions::new().append(true).open(office.path("log")).unwrap();
    tail.write_all(b"{\"unfin").unwrap();
    assert!(matches!(office.open_with(anchors()), Err(OpenError::Append(_))));
    assert!(office.text("log").ends_with("{\"unfin"), "a recovery was not recorded");

    is_down.store(false, Ordering::SeqCst);
    let mut log = office.open_with(anchors()).unwrap();
    assert!(office.text("log").contains("log_recovered"));
    append(&mut log, 20_000).unwrap();
    drop(log);
    let receipts = parse_receipts(&office.text("log.anchors")).unwrap();
    let names: Vec<_> = receipts.iter().map(|r| (r.anchor.as_str(), r.size)).collect();
    let both = |size| [("witness", size), ("unreliable", size)];
    assert_eq!(names, [both(4), both(5)].concat());
    assert_eq!(office.check().unwrap().unchecked, ["unreliable".to_owned()].into());
}

#[test]
fn a_log_can_get_anchors_later_but_not_do_without_them_for_a_while() {
    let office = Office::new();
    write(&mut office.open_with(Vec::new()).unwrap(), "a", 6);
    assert!(matches!(office.check(), Err(VerifyError::NothingAnchored(_))));
    drop(office.open().unwrap());
    assert_eq!(sizes(&office.text("log.anchors")), [6]);
    office.check().unwrap();
    write(&mut office.open_with(Vec::new()).unwrap(), "a", 5);
    drop(office.open().unwrap());
    assert!(matches!(office.check(), Err(VerifyError::NotAnchored { size: 8, .. })));
}

#[test]
fn an_interrupted_write_to_the_witness_is_finished() {
    let office = Office::new();
    write(&mut office.open().unwrap(), "a", 8);
    let [first, second] = {
        let text = office.text("witness");
        let mut lines = text.split_inclusive('\n').map(str::to_owned);
        [lines.next().unwrap(), lines.next().unwrap()]
    };
    let receipts = office.text("log.anchors");
    for (left, expected) in [
        // It arrived, but there was no time for the receipt.
        (second.clone(), second.clone()),
        (String::new(), second.clone()),
        (second[..30].to_owned(), format!("{}\n{second}", &second[..30])),
        (second.trim_end().to_owned(), format!("{}\n{second}", second.trim_end())),
        (
            format!("{}\n{}", &second[..30], &second[..9]),
            format!("{}\n{}\n{second}", &second[..30], &second[..9]),
        ),
    ] {
        fs::write(office.path("witness"), format!("{first}{left}")).unwrap();
        fs::write(office.path("log.anchors"), &receipts).unwrap();
        office.drop_lines("log.anchors", |at| at == 1);
        drop(office.open().unwrap_or_else(|e| panic!("{left:?}: {e}")));
        assert_eq!(office.text("witness"), format!("{first}{expected}"));
        assert_eq!(office.text("log.anchors"), receipts);
        office.check().unwrap();
    }
    // Something else in between is no interrupted write.
    fs::write(office.path("witness"), format!("{first}{{\"other\n{second}")).unwrap();
    assert!(matches!(office.check(), Err(VerifyError::BadSeal(_))));
}

const TIMESTAMPED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/timestamped");

fn fixture(name: &str) -> Vec<u8> {
    fs::read(Path::new(TIMESTAMPED).join(name)).unwrap()
}

fn authority(root: &str) -> Authority {
    Authority::from_pem(&fixture(root)).unwrap()
}

/// SHA-256 of `checkpoint`, which the fixtures are for.
fn digest() -> [u8; 32] {
    hex::decode(sha256_hex("checkpoint")).unwrap().try_into().unwrap()
}

const NONCE: &[u8; 8] = b"ABCDEFGH";

/// A copy of the log in the fixtures, which has 10 events and timestamps for the
/// checkpoints over 4 and 8 of them.
fn timestamped() -> Office {
    let office = Office::new();
    office.put_back(
        &["events", "events.head", "events.checkpoints", "events.anchors"]
            .map(|name| Some(fixture(name))),
    );
    office
}

fn check_stamps(office: &Office, root: &str, minutes: u64) -> Result<AnchorReport, VerifyError> {
    let authority = Some(authority(root));
    let outside = Outside { witness: None, authority, max_delay_ms: minutes * MINUTE };
    verify_anchored(&office.path("log"), &key().verifying_key(), &[], &outside)
}

#[test]
fn invariant_07_timestamps_tell_when_a_history_was_signed() {
    let office = timestamped();
    let report = check_stamps(&office, "root.crt", 10).unwrap();
    let coverage = Coverage {
        anchor: "rfc3161",
        checkpoints: 2,
        events: 8,
        stamped: Some("20270115080148.5Z".into()),
    };
    assert_eq!((report.anchors, report.unchecked), (vec![coverage], Default::default()));

    // The second one was made 100 seconds after its checkpoint, as if the log
    // had been written anew by then.
    let late = check_stamps(&office, "root.crt", 1);
    assert!(matches!(late, Err(VerifyError::WrongTime { size: 8, .. })), "{late:?}");
    let error = check_stamps(&office, "other-root.crt", 10).unwrap_err();
    assert!(matches!(error, VerifyError::BadStamp { size: 4, .. }), "{error}");

    office.drop_lines("log.anchors", |at| at == 1);
    let result = check_stamps(&office, "root.crt", 10);
    assert!(matches!(result, Err(VerifyError::NotAnchored { anchor: "rfc3161", size: 8 })));
    office.drop_lines("log.anchors", |_| true);
    let result = check_stamps(&office, "root.crt", 10);
    assert!(matches!(result, Err(VerifyError::NothingAnchored("rfc3161"))));

    let office = timestamped();
    office.drop_lines("log.checkpoints", |at| at == 0);
    let result = check_stamps(&office, "root.crt", 10);
    assert!(matches!(result, Err(VerifyError::MissingCheckpoint(4))));

    // A timestamp for another checkpoint.
    let office = timestamped();
    let mut receipts = parse_receipts(&office.text("log.anchors")).unwrap();
    receipts[0].proof = receipts[1].proof.clone();
    let line = |receipt| serde_json::to_string(receipt).unwrap() + "\n";
    fs::write(office.path("log.anchors"), receipts.iter().map(line).collect::<String>()).unwrap();
    let error = check_stamps(&office, "root.crt", 10).unwrap_err().to_string();
    assert!(error.contains("something else"), "{error}");
}

#[test]
fn the_verifier_says_what_is_anchored_and_what_was_not_checked() {
    let office = timestamped();
    let public = office.path("log.pub");
    fs::write(&public, hex::encode(key().verifying_key().as_bytes())).unwrap();
    let root = |name: &str| format!("{TIMESTAMPED}/{name}");
    let run = |arguments: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_agenttaint-verify"));
        command.arg(office.path("log")).arg("--public-key").arg(&public).args(arguments);
        let done = command.output().unwrap();
        let text = [done.stdout, done.stderr].concat();
        (done.status.code(), String::from_utf8(text).unwrap())
    };
    for (arguments, code, expected) in [
        (vec![], 0, "NOT CHECKED: receipts of \"rfc3161\"; give --timestamp-ca"),
        (
            vec!["--timestamp-ca", &root("root.crt")],
            0,
            "rfc3161: 2 checkpoints, up to event 8 of 10, last stamped at 20270115080148.5Z",
        ),
        (vec!["--timestamp-ca", &root("root.crt"), "--max-delay", "1"], 1, "NOT INTACT"),
        (vec!["--timestamp-ca", &root("other-root.crt")], 1, "NOT INTACT"),
        (vec!["--timestamp-ca", &root("events")], 2, "no certificate"),
        (vec!["--witness", &root("none")], 2, "cannot verify"),
        (vec!["--witness", office.path("witness").to_str().unwrap()], 1, "NOT INTACT"),
    ] {
        let (found, text) = run(&arguments);
        assert_eq!(found, Some(code), "{arguments:?}: {text}");
        assert!(text.contains(expected), "{arguments:?}: {text}");
    }
}

#[test]
fn answers_of_an_authority_are_checked() {
    let root = authority("root.crt");
    for name in ["reply-rsa.der", "reply-p384.der"] {
        let reply = fixture(name);
        let (token, stamp) = root.read_reply(&reply, &digest(), NONCE).unwrap();
        assert_eq!(root.verify(token, &digest()), Ok(stamp), "{name}");
        let read = |digest: &[u8], nonce| root.read_reply(&reply, digest, nonce).unwrap_err();
        assert_eq!(read(&[0; 32], NONCE), StampError::WrongDigest);
        assert_eq!(read(&digest(), b"ABCDEFGI"), StampError::WrongNonce);
        let other = authority("other-root.crt").verify(token, &digest());
        assert!(matches!(other, Err(StampError::Untrusted(_))), "{other:?}");
    }
    let reply = fixture("reply-refused.der");
    let refused = root.read_reply(&reply, &digest(), NONCE);
    assert_eq!(refused.unwrap_err(), StampError::Refused(2));

    for (name, is_good) in
        [("token-in-past.der", true), ("token-extended.der", true), ("token-past.der", false)]
    {
        assert_eq!(root.verify(&fixture(name), &digest()).is_ok(), is_good, "{name}");
    }
    // Made for a web server, though by the same root.
    let web = root.verify(&fixture("token-web.der"), &digest());
    assert_eq!(web, Err(StampError::WrongPurpose));
    let critical = root.verify(&fixture("token-critical.der"), &digest());
    assert_eq!(critical, Err(StampError::Unsupported));
}

#[test]
fn only_an_answer_to_this_request_and_of_this_time_gets_a_receipt() {
    let asked = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&asked);
    let mut anchor = Timestamps::new(authority("root.crt"), move |request: &[u8]| {
        seen.fetch_add(1, Ordering::SeqCst);
        // What was asked for, up to the nonce, which is another one every time.
        assert_eq!(request[..58], agent_os_audit_log::request(&digest(), NONCE)[..58]);
        assert_ne!(request[58..], agent_os_audit_log::request(&digest(), NONCE)[58..]);
        Ok(fixture("reply-rsa.der"))
    });
    let error = anchor.submit("checkpoint", 0).unwrap_err().to_string();
    assert!(error.contains("another request"), "{error}");
    let mut broken = Timestamps::new(authority("root.crt"), |_: &[u8]| Ok(Vec::new()));
    assert!(broken.submit("checkpoint", 0).is_err());
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    for pem in ["", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"] {
        assert!(Authority::from_pem(pem.as_bytes()).is_err());
    }
}

static REPLIES: LazyLock<[Vec<u8>; 2]> =
    LazyLock::new(|| ["reply-rsa.der", "reply-p384.der"].map(fixture));

proptest! {
    /// Some bytes, such as those of an unused certificate, are not signed. None
    /// of them changes what a timestamp says.
    #[test]
    fn invariant_07_no_change_to_a_timestamp_changes_what_it_says(
        which in 0usize..2,
        at in any::<prop::sample::Index>(),
        flip in 1u8..,
        cut in any::<bool>(),
    ) {
        let root = authority("root.crt");
        let good = &REPLIES[which];
        let (_, stamp) = root.read_reply(good, &digest(), NONCE).unwrap();
        let mut changed = good.clone();
        let at = at.index(changed.len());
        if cut { changed.truncate(at) } else { changed[at] ^= flip }
        if let Ok((_, found)) = root.read_reply(&changed, &digest(), NONCE) {
            prop_assert!(!cut);
            prop_assert_eq!(found, stamp);
        }
    }

    /// Receipts have one spelling, like everything else that is stored.
    #[test]
    fn what_is_read_as_receipts_is_written_the_same(text in ".{0,80}") {
        let receipt = Receipt {
            contract_version: ContractVersion::CURRENT,
            anchor: text.clone(),
            size: 1,
            checkpoint: String::new(),
            proof: None,
        };
        let line = serde_json::to_string(&receipt).unwrap();
        prop_assert_eq!(parse_receipts(&format!("{line}\n{line}")).unwrap(), vec![receipt]);
        for other in [format!(" {line}\n"), format!("{text}\n")] {
            prop_assert!(parse_receipts(&other).is_err());
        }
    }
}
