//! Lets a harness in another language run the parts of the conformance corpus
//! that need more than the installed programs. Reads one JSON object per line
//! and answers each with one line.
#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

#[path = "../tests/support/mod.rs"]
mod support;

use agent_os_audit_log::read_signing_key;
use agent_os_contracts::ToolCall;
use agent_os_gateway::{McpFirewall, Route};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;
use support::corpus::{ReferenceCase, Seen, encode_again, faulty, label, write_log};
use support::{SESSION, balanced, call};

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Job {
    /// The provenance of every piece of one argument.
    Label { context: Vec<Seen>, name: String, value: Value },
    /// Reads a contract and writes it again.
    Contract { name: String, value: Value },
    /// The verdicts on a case of the Python reference.
    Decide(Box<ReferenceCase>),
    /// The answer to a call when one component is broken.
    Fault { fault: String, call: ToolCall },
    /// Writes the log the tampering cases start from.
    Log { path: PathBuf, key: PathBuf },
}

fn run(job: Job) -> Value {
    match job {
        Job::Label { context, name, value } => {
            let report = label(&context, &name, value);
            json!(report.arguments[&name].sub_spans)
        }
        Job::Contract { name, value } => match encode_again(&name, value) {
            Ok(value) => json!({ "value": value }),
            Err(error) => json!({ "error": error }),
        },
        Job::Decide(case) => json!(case.decide()),
        Job::Fault { fault, call: action } => {
            let setup = balanced();
            let mut firewall = McpFirewall::new(faulty(&fault, &setup), &setup.config, SESSION);
            match firewall.from_client(&call(1, &action.name, action.arguments.into())) {
                Route::Reply(text) => serde_json::from_str(&text).unwrap(),
                other => json!({ "released": format!("{other:?}") }),
            }
        }
        Job::Log { path, key } => {
            write_log(&path, read_signing_key(&key).unwrap());
            json!({})
        }
    }
}

fn main() {
    for line in std::io::stdin().lines() {
        let job: Job = serde_json::from_str(&line.unwrap()).unwrap();
        println!("{}", run(job));
    }
}
