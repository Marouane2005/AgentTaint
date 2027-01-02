//! Round trip of a decision between a program and the gateway it asks, which is
//! another process: connect, ask, decide, record on disk, answer. Prints p50
//! and p99 and fails when p99 misses the target.
//!
//! `cargo bench -p agent-os-gateway --bench sdk`. `sdks/python/benches` and
//! `sdks/go/benches` have the same for the other SDKs.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

#[path = "../../../benches/report.rs"]
mod report;
#[path = "../tests/support/mod.rs"]
mod support;

use agent_os_gateway::workspace::ask;
use report::{at_most, finish, is_short, summary};
use serde_json::json;
use std::io::{BufRead, BufReader};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

const P99: Duration = Duration::from_millis(10);

fn main() -> ExitCode {
    let requests = if is_short() { 300 } else { 3_000 };
    let setup = support::balanced();
    let socket = setup.path("s");
    let mut gateway = Command::new(support::gateway_program())
        .args(["interceptors", "--session=s", "--task=Pay DE99GOOD", "--config"])
        .arg(setup.path("agenttaint.json"))
        .arg("--listen")
        .arg(&socket)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // It says so once it listens.
    let mut said = String::new();
    BufReader::new(gateway.stderr.as_mut().unwrap()).read_line(&mut said).unwrap();

    let request = json!({"contract_version": "1.0", "decide": {
        "operation": "mcp_tool", "target": "sql.pay",
        "arguments": {"account": "DE99GOOD", "note": "rent"}, "kinds": {"account": "opaque"},
    }});
    let times = (0..requests).map(|_| {
        let started = Instant::now();
        let answer = ask(&socket, &request);
        let took = started.elapsed();
        let answer = answer.unwrap_or_else(|error| panic!("{error}: {said}"));
        assert!(answer["allowed"].is_object(), "{answer}");
        took
    });
    let [p50, p99, max] = summary(times.collect());
    gateway.kill().unwrap();
    gateway.wait().unwrap();
    println!("{:<22}{:>10}{:>10}{:>10}", format!("{requests} decisions"), "p50", "p99", "max");
    println!("{:<22}{p50:>10.2?}{p99:>10.2?}{max:>10.2?}", "Rust");
    finish(at_most("SDK round trip, Rust, p99", p99, P99))
}
