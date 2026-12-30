//! Round trip of an HTTP request through the egress proxy, over real sockets.
//! The decision and the answer are on disk before the client gets anything.
//! Prints p50 and p99 and fails when p99 misses the target.
//!
//! `cargo bench -p agent-os-gateway --bench http`. The target is for what the
//! proxy adds, and is compared with the whole round trip, which is more.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

#[path = "../../../benches/report.rs"]
mod report;
#[path = "../tests/support/mod.rs"]
mod support;

use agent_os_gateway::egress::Egress;
use agent_os_policy_engine::Preset;
use report::{at_most, finish, is_short, summary};
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use support::Setup;
use support::net::{send, status, with_length};

const P99: Duration = Duration::from_millis(10);

/// Answers every request with the same small page.
fn server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let page = with_length("HTTP/1.1 200 OK\r\n", &"An invoice over 70 euros. ".repeat(40));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let head = BufReader::new(&stream).lines().map(Result::unwrap);
            head.take_while(|line| !line.is_empty()).for_each(drop);
            stream.write_all(page.as_bytes()).unwrap();
        }
    });
    address
}

fn main() -> ExitCode {
    let requests = if is_short() { 200 } else { 1_000 };
    let server = server();
    let setup = Setup::new(Preset::Balanced, vec![format!("http://{server}/v1/")]);
    let firewall = Arc::new(Mutex::new(setup.firewall()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = listener.local_addr().unwrap();
    std::thread::spawn(move || Egress::serve(&listener, firewall, vec![server.to_string()]));

    let ask = |address: SocketAddr, host: &str, url: String, expected: u16| {
        let request = format!("GET {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let started = Instant::now();
        let answer = send(address, &request);
        let took = started.elapsed();
        assert_eq!(status(&answer), expected, "{answer}");
        took
    };
    let [mut direct, mut allowed, mut refused] = [const { Vec::new() }; 3];
    let host = server.to_string();
    for id in 0..requests {
        direct.push(ask(server, &host, format!("/v1/invoices/{id}"), 200));
        allowed.push(ask(proxy, &host, format!("http://{server}/v1/invoices/{id}"), 200));
        refused.push(ask(proxy, "evil.example", format!("http://evil.example/?id={id}"), 403));
    }
    let [direct, allowed, refused] = [direct, allowed, refused].map(summary);
    println!("{:<22}{:>10}{:>10}{:>10}", format!("{requests} each"), "p50", "p99", "max");
    let rows = [("without the proxy", direct), ("allowed", allowed), ("refused", refused)];
    for (name, [p50, p99, max]) in rows {
        println!("{name:<22}{p50:>10.2?}{p99:>10.2?}{max:>10.2?}");
    }
    finish(at_most("HTTP decision, round trip, p99", allowed[1].max(refused[1]), P99))
}
