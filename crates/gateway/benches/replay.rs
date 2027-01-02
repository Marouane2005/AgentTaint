//! Speed of a replay, compared with the session it repeats. Fails when that
//! misses the target.
//!
//! `cargo bench -p agent-os-gateway --bench replay`. The session is recorded
//! without pauses. An agent needs some time between two calls, so real time is
//! what the gateway took and a pause for every call. The pause is the one of the
//! `tenants` benchmark, which is short for an agent.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

#[path = "../../../benches/report.rs"]
mod report;
#[path = "../tests/support/mod.rs"]
mod support;

use agent_os_gateway::Route;
use report::{at_least, finish, is_short, summary};
use serde_json::json;
use std::process::ExitCode;
use std::time::{Duration, Instant};

const TARGET: f64 = 10.0;
const PAUSE: Duration = Duration::from_millis(100);

fn main() -> ExitCode {
    let calls = if is_short() { 200 } else { 1_000 };
    let setup = support::balanced().recorded();
    let mut firewall = setup.firewall();
    support::see_user(firewall.gateway(), "Answer the mail of dana@corp.example");
    let started = Instant::now();
    for id in 0..calls {
        let (tool, arguments) = match id % 2 {
            0 => ("email.read", json!({"message_id": id.to_string()})),
            _ => {
                let body = format!("Thanks, we got number {id}.");
                ("email.send", json!({"to": "dana@corp.example", "body": body}))
            }
        };
        let route = firewall.from_client(&support::call(id, tool, arguments));
        assert!(matches!(route, Route::Forward(_)), "{tool} was not let through");
        let text = format!("Message {id}: the invoice over {} euros is attached.", id * 7);
        let result = json!({"content": [{"type": "text", "text": text}]});
        firewall.from_server(&json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string());
    }
    let live = started.elapsed();
    drop(firewall);

    // From opening the files to the last decision, as the command does it.
    let times = (0..5).map(|_| {
        let started = Instant::now();
        let report = setup.replay().unwrap().check().unwrap();
        assert_eq!(report.decisions, calls);
        started.elapsed()
    });
    let [replay, ..] = summary(times.collect());
    let speed = |real: Duration| real.as_secs_f64() / replay.as_secs_f64();
    let paced = live + PAUSE * u32::try_from(calls).unwrap();
    let rate = calls as f64 / replay.as_secs_f64();
    println!("{calls} decisions: replayed in {replay:.2?}, {rate:.0} decisions/s");
    println!("{:<34}{live:>10.2?}{:>8.1}x", "recorded without pauses", speed(live));
    println!("{:<34}{paced:>10.2?}{:>8.1}x", "with 100 ms between two calls", speed(paced));
    finish(at_least("replay speed, against real time", speed(paced), TARGET, "x"))
}
