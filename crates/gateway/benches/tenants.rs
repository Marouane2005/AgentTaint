//! Latency of a decision while many tenants work at once. Every tenant has a
//! gateway, keys and a log of its own, and every decision is on disk before it
//! counts. Prints p50 and p99 and fails when one misses the target.
//!
//! `cargo bench -p agent-os-gateway --bench tenants`. Logs go to `TMPDIR`. A
//! decision waits for the disk several times, so the last line says how long
//! one wait takes there. `TMPDIR=/dev/shm` measures the gateway alone.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

#[path = "../../../benches/report.rs"]
mod report;

use agent_os_audit_log::{generate_key_pair, read_verifying_key, verify_log};
use agent_os_contracts::{SourceKind, Trust};
use agent_os_gateway::{Config, McpFirewall, Route};
use report::{at_most, finish, is_short, summary};
use serde_json::json;
use std::io::Write;
use std::process::ExitCode;
use std::sync::Barrier;
use std::time::{Duration, Instant};

const P50: Duration = Duration::from_millis(2);
const P99: Duration = Duration::from_millis(10);
/// What an agent does between two calls.
const PAUSE: Duration = Duration::from_millis(100);

/// One tenant's agent: reads mail and answers it until the time is up.
fn work(start: &Barrier, tenant: usize, time: Duration) -> Vec<Duration> {
    let dir = tempfile::tempdir().unwrap();
    for name in ["log", "approver"] {
        generate_key_pair(dir.path(), name).unwrap();
    }
    let mut config = Config::starter();
    std::fs::create_dir(dir.path().join(&config.approvals_dir)).unwrap();
    config.allowlist = vec![format!("team{tenant}@corp.example")];
    let path = dir.path().join("agenttaint.json");
    std::fs::write(&path, serde_json::to_string(&config).unwrap()).unwrap();
    let mut firewall = McpFirewall::open(&Config::load(&path).unwrap(), "s").unwrap();
    let task = format!("Answer the mail of team{tenant}@corp.example");
    let (source, trust) = (SourceKind::UserInstruction, Trust::Trusted);
    firewall.gateway().observe("s", source, trust, "task", task).unwrap();

    let mut times = Vec::new();
    start.wait();
    // Not all in the same moment.
    std::thread::sleep(PAUSE / 64 * u32::try_from(tenant % 64).unwrap());
    let begun = Instant::now();
    while begun.elapsed() < time {
        let id = times.len();
        let (tool, arguments) = match id % 2 {
            0 => ("email.read", json!({"message_id": id.to_string()})),
            _ => {
                let to = format!("team{tenant}@corp.example");
                ("email.send", json!({"to": to, "body": format!("Thanks, we got number {id}.")}))
            }
        };
        let params = json!({"name": tool, "arguments": arguments});
        let call = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params});
        let asked = Instant::now();
        let route = firewall.from_client(&call.to_string());
        times.push(asked.elapsed());
        assert!(matches!(route, Route::Forward(_)), "{tool} was not let through");
        let text = format!("Message {id}: the invoice over {} euros is attached.", id * 7);
        let result = json!({"content": [{"type": "text", "text": text}]});
        firewall.from_server(&json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string());
        std::thread::sleep(PAUSE);
    }
    drop(firewall);
    let key = read_verifying_key(&dir.path().join("log.pub")).unwrap();
    verify_log(&Config::load(&path).unwrap().audit_log, &key, &[]).unwrap();
    times
}

/// How long the disk takes to keep one record, with nothing else to do.
fn one_sync() -> Duration {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(&[b'x'; 900]).unwrap();
    let asked = Instant::now();
    file.sync_data().unwrap();
    let took = asked.elapsed();
    std::thread::sleep(Duration::from_millis(10));
    took
}

fn main() -> ExitCode {
    let time = Duration::from_secs(if is_short() { 3 } else { 8 });
    let mut worst = [Duration::ZERO; 2];
    println!("{:<10}{:>12}{:>10}{:>10}{:>10}", "tenants", "decisions/s", "p50", "p99", "max");
    for tenants in [1, 16, 64] {
        let start = Barrier::new(tenants);
        let times: Vec<Duration> = std::thread::scope(|scope| {
            let start = &start;
            let all: Vec<_> =
                (0..tenants).map(|t| scope.spawn(move || work(start, t, time))).collect();
            all.into_iter().flat_map(|one| one.join().unwrap()).collect()
        });
        let rate = times.len() as f64 / time.as_secs_f64();
        let [p50, p99, max] = summary(times);
        println!("{tenants:<10}{rate:>12.0}{p50:>10.2?}{p99:>10.2?}{max:>10.2?}");
        worst = [worst[0].max(p50), worst[1].max(p99)];
    }
    let [p50, p99, max] = summary((0..500).map(|_| one_sync()).collect());
    println!("{:<22}{p50:>10.2?}{p99:>10.2?}{max:>10.2?}", "one sync of the disk");
    let p50 = at_most("MCP decision, up to 64 tenants, p50", worst[0], P50);
    finish(at_most("MCP decision, up to 64 tenants, p99", worst[1], P99) && p50)
}
