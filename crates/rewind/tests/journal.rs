//! The lease, the fence and the limits, which the cases of the reference
//! do not reach.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use std::fs;

use agent_os_rewind::{Entry, Event, Fence, Ledger, MAX_BYTES, Source, logic};
use serde_json::json;

fn lease(epoch: u64) -> Entry {
    Entry { epoch, event: Event::LeaseTaken { token_sha256: "t".into() } }
}

#[test]
fn only_the_current_lease_writes() {
    let mut ledger = Ledger::default();
    let intent = |epoch| {
        serde_json::from_value::<Entry>(json!({
            "epoch": epoch, "event": "INTENT_RECORDED", "call_id": "a", "tool": "t",
            "jsonrpc_id": 1, "business_key": "k", "business_key_trust": "CALL_ID_FALLBACK",
            "arguments_sha256": "h",
        }))
        .unwrap()
    };
    assert!(ledger.apply("s", 1, 0, &intent(0)).is_ok());
    assert!(ledger.apply("", 2, 0, &lease(3)).is_ok());
    for epoch in [0, 2, 3] {
        assert!(ledger.apply("", 3, 0, &lease(epoch)).is_err());
    }
    let sent = |epoch| Entry { epoch, event: Event::Forwarded { call_id: "a".into() } };
    assert!(ledger.apply("s", 3, 0, &sent(0)).is_err());
    assert!(ledger.apply("s", 3, 0, &sent(4)).is_err());
    assert!(ledger.apply("s", 3, 0, &sent(3)).is_ok());
}

#[test]
fn a_new_lease_fences_the_old_writer() {
    let folder = tempfile::tempdir().unwrap();
    let log = folder.path().join("audit.log");
    fs::write(&log, "").unwrap();
    let first = Fence::take(&log, 0).unwrap();
    assert_eq!(first.epoch(), 1);
    first.check().unwrap();
    // A log that knows a later lease than the fence file, and the reverse.
    let second = Fence::take(&log, 7).unwrap();
    assert_eq!(second.epoch(), 8);
    assert_eq!(Fence::take(&log, 2).unwrap().epoch(), 9);
    assert_ne!(first.token_sha256(), second.token_sha256());
    assert!(first.check().is_err());
    assert!(second.check().is_err());
}

#[test]
fn a_replaced_log_or_a_lost_fence_file_stops_the_writer() {
    let folder = tempfile::tempdir().unwrap();
    let (log, fence) = (folder.path().join("audit.log"), folder.path().join("audit.log.fence"));
    fs::write(&log, "").unwrap();
    let writer = Fence::take(&log, 0).unwrap();
    let kept = fs::read(&fence).unwrap();
    fs::remove_file(&fence).unwrap();
    assert!(writer.check().is_err());
    fs::write(&fence, "{").unwrap();
    assert!(writer.check().is_err());
    assert!(Fence::take(&log, 0).is_err(), "a damaged fence must not restart at 1");
    fs::write(&fence, kept).unwrap();
    writer.check().unwrap();
    // The old file still exists, so its inode is not used again.
    fs::rename(&log, folder.path().join("old.log")).unwrap();
    fs::write(&log, "").unwrap();
    assert!(writer.check().is_err());
}

#[test]
fn files_and_rules_are_bounded() {
    let source = |length: usize| format!("{{\"input\":\"{}\"}}", "x".repeat(length - 12));
    assert!(Source::parse(source(MAX_BYTES).as_bytes()).is_ok());
    assert!(Source::parse(source(MAX_BYTES + 1).as_bytes()).is_err());
    let rule = |length: usize| json!({ "cat": ["é".repeat(length)] });
    assert!(logic::validate(&rule(8186)).is_ok());
    assert!(logic::validate(&rule(8187)).is_err());
}
