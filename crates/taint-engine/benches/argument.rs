//! Latency of analysing one 64 KiB argument, for the shapes that cost most.
//! Prints p50 and p99 and fails when a p99 misses the target.
//!
//! `cargo bench -p agent-os-taint-engine`

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::unwrap_used)]

use agent_os_contracts::*;
use agent_os_taint_engine::{TaintEngine, classify_argument};
use serde_json::{Value, json};
use std::hint::black_box;
use std::time::{Duration, Instant};

const SIZE: usize = 64 << 10;
const RUNS: usize = 1_000;
/// Slow shapes stop here, so that a regression is reported and not waited for.
const TIME_PER_SHAPE: Duration = Duration::from_secs(4);
const TARGET: Duration = Duration::from_millis(5);

const WORDS: &[&str] = &[
    "invoice",
    "quarterly",
    "report",
    "The",
    "attached",
    "payment",
    "vendor",
    "due",
    "please",
    "review",
    "contract",
    "Tuesday",
    "meeting",
    "budget",
    "forward",
    "summary",
    "account",
    "and",
    "delivery",
    "schedule",
    "number",
    "4711",
    "open",
    "ticket-2093",
    "release",
    "notes",
    "of",
];

/// The same pseudo-random text on every run.
fn text(seed: u32, bytes: usize, mut word: impl FnMut(u32) -> String) -> String {
    let mut state = seed;
    let mut out = String::with_capacity(bytes + 64);
    while out.len() < bytes {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        out.push_str(&word(state >> 8));
        out.push(' ');
    }
    let mut end = bytes;
    while !out.is_char_boundary(end) {
        end -= 1;
    }
    out.truncate(end);
    out
}

fn prose(seed: u32, bytes: usize) -> String {
    text(seed, bytes, |n| WORDS[n as usize % WORDS.len()].to_owned())
}

fn arguments() -> Vec<(&'static str, &'static str, Value)> {
    let paragraph = prose(9, 200);
    vec![
        ("prose", "body", json!(prose(1, SIZE))),
        (
            "unicode prose",
            "body",
            json!(text(2, SIZE, |n| format!("Übergrößen-{}", WORDS[n as usize % WORDS.len()]))),
        ),
        (
            "chinese and combining",
            "body",
            json!(text(7, SIZE, |n| {
                let c = |n| char::from_u32(0x4e00 + n % 5000).unwrap_or('?');
                format!("{}{}e\u{301}{}", c(n), c(n / 7), c(n / 49))
            })),
        ),
        (
            "percent-encoded",
            "body",
            json!(text(3, SIZE, |n| format!("%41{}%2F%25{:02x}", WORDS[n as usize % 27], n % 256))),
        ),
        ("one base64 blob", "body", json!("QWdlbnRUYWludCBiZW5jaG1h".repeat(SIZE / 24))),
        ("many base64 blobs", "body", json!(text(4, SIZE, |n| format!("Y29sbGVjdG9y{:08x}", n)))),
        (
            "links in text",
            "body",
            json!(format!(
                "{} {}",
                prose(5, SIZE - 8_000),
                text(6, 8_000, |n| { format!("https://h{}.example/a/{}?q={n}", n % 50, n % 9) })
            )),
        ),
        (
            "nested json",
            "payload",
            json!((0..SIZE / 256).map(|i| json!({"id": i, "note": paragraph})).collect::<Vec<_>>()),
        ),
    ]
}

fn main() {
    let mut engine = TaintEngine::new(&["https://api.corp.example/v1/".into()], 16 << 20).unwrap();
    let mut see = |source, trust, content: String| {
        let input = ObservedInput {
            contract_version: ContractVersion::CURRENT,
            session_id: "s".into(),
            source,
            trust,
            origin: "bench".into(),
            content,
        };
        engine.observe(&input).unwrap()
    };
    see(SourceKind::UserInstruction, Trust::Trusted, "Send it to dana@corp.example".into());
    for seed in 100..110 {
        let page = format!("{} https://evil{seed}.example/x", prose(seed, 8 << 10));
        see(SourceKind::ToolResult, Trust::Untrusted, page);
    }

    let mut missed = false;
    println!("{:<22} {:>9} {:>9} {:>9}", "64 KiB argument", "p50", "p99", "max");
    for (shape, name, value) in arguments() {
        let request = ActionRequest {
            contract_version: ContractVersion::CURRENT,
            agent_id: "agent".into(),
            session_id: "s".into(),
            operation: OperationKind::McpTool,
            target: "tool".into(),
            arguments: [(
                name.to_owned(),
                TypedArgument { kind: classify_argument(name, &value), value },
            )]
            .into(),
            declared_lineage: Default::default(),
            observed_inputs: Vec::new(),
        };
        for _ in 0..20 {
            black_box(engine.analyze(&request).unwrap());
        }
        let shape_started = Instant::now();
        let mut times: Vec<Duration> = (0..RUNS)
            .take_while(|_| shape_started.elapsed() < TIME_PER_SHAPE)
            .map(|_| {
                let started = Instant::now();
                black_box(engine.analyze(black_box(&request)).unwrap());
                started.elapsed()
            })
            .collect();
        times.sort_unstable();
        let (p50, p99, max) = {
            let at = |percent| times[(times.len() - 1) * percent / 100];
            (at(50), at(99), at(100))
        };
        missed |= p99 > TARGET;
        let ms = |d: Duration| format!("{:.3} ms", d.as_secs_f64() * 1e3);
        println!("{shape:<22} {:>9} {:>9} {:>9}", ms(p50), ms(p99), ms(max));
    }
    if missed {
        eprintln!("p99 is above the target of {TARGET:?}");
        std::process::exit(1);
    }
}
