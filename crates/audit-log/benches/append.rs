//! Latency of an append that is on disk before it returns, with one writer.
//! Prints p50 and p99 and fails when p99 misses the target.
//!
//! `cargo bench -p agent-os-audit-log --bench append`. The log goes to `TMPDIR`,
//! which has to be on a real disk. The second line is the least any durable
//! append takes there: one block, overwritten in place and synced.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::unwrap_used)]

#[path = "../../../benches/report.rs"]
mod report;

use agent_os_audit_log::{
    AuditLog, generate_key_pair, read_signing_key, read_verifying_key, verify_log,
};
use agent_os_contracts::{AuditSink, EventKind};
use report::{at_most, finish, is_short, summary};
use serde_json::json;
use std::io::{Seek, Write};
use std::process::ExitCode;
use std::time::{Duration, Instant};

const P99: Duration = Duration::from_millis(1);
/// As in the starter configuration of the gateway.
const CHECKPOINT_EVERY: u64 = 64;

fn main() -> ExitCode {
    let events = if is_short() { 2_000 } else { 20_000 };
    let dir = tempfile::tempdir().unwrap();
    generate_key_pair(dir.path(), "log").unwrap();
    let path = dir.path().join("audit.log");
    let key = read_signing_key(&dir.path().join("log.key")).unwrap();
    let mut log = AuditLog::open(&path, key, CHECKPOINT_EVERY, 0, |_| {}).unwrap();
    // As long as the record of a typical decision.
    let payload = json!({ "decision": "x".repeat(900) });
    let mut disk = tempfile::tempfile().unwrap();
    let (mut appends, mut syncs) = (Vec::new(), Vec::new());
    // In turns, so that both see the same disk.
    for event in 0..events {
        let started = Instant::now();
        log.append("s", EventKind::Decision, &payload, Some("d"), event).unwrap();
        appends.push(started.elapsed());

        disk.rewind().unwrap();
        let started = Instant::now();
        disk.write_all(&[b'x'; 4096]).unwrap();
        disk.sync_data().unwrap();
        syncs.push(started.elapsed());
    }
    drop(log);
    let public = read_verifying_key(&dir.path().join("log.pub")).unwrap();
    assert_eq!(verify_log(&path, &public, &[]).unwrap().events, events);

    println!("{:<22}{:>10}{:>10}{:>10}", format!("{events} events"), "p50", "p99", "max");
    let append = summary(appends);
    for (name, [p50, p99, max]) in [("append", append), ("one block and a sync", summary(syncs))] {
        println!("{name:<22}{p50:>10.2?}{p99:>10.2?}{max:>10.2?}");
    }
    finish(at_most("audit append, durable, p99", append[1], P99))
}
