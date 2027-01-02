//! Enforces the crate dependency rules of the architecture.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

/// Every permitted dependency between workspace crates.
const ALLOWED: &[(&str, &[&str])] = &[
    ("contracts", &[]),
    ("seccomp-notify", &[]),
    ("sandbox-process", &["contracts", "seccomp-notify"]),
    ("sandbox-ebpf", &["contracts", "policy-backend-ebpf"]),
    ("sandbox-microvm", &["contracts"]),
    ("taint-engine", &["contracts"]),
    ("policy-engine", &["contracts"]),
    ("policy-dsl", &["contracts"]),
    ("policy-backend-wasm", &["contracts", "policy-dsl"]),
    // The two engines are what its tests compare it with.
    ("policy-backend-ebpf", &["contracts", "policy-dsl", "policy-engine", "taint-engine"]),
    ("audit-log", &["contracts"]),
    ("compliance-export", &["contracts", "audit-log"]),
    ("log-collector", &["contracts", "audit-log"]),
    ("capabilities", &["contracts"]),
    ("graphql-inspect", &[]),
    ("replay-db", &[]),
    ("rewind", &["contracts"]),
    ("scheduler", &[]),
    ("kernel-bus", &["contracts"]),
    (
        "gateway",
        &[
            "contracts",
            "taint-engine",
            "policy-engine",
            "policy-dsl",
            "audit-log",
            "compliance-export",
            "capabilities",
            "graphql-inspect",
            "replay-db",
            "rewind",
            "scheduler",
            "kernel-bus",
        ],
    ),
];

#[test]
fn invariant_16_crates_depend_only_on_contracts() {
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--no-deps", "--offline", "--format-version", "1"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let metadata: Value = serde_json::from_slice(&output.stdout).unwrap();
    let ours = |name: &Value| name.as_str()?.strip_prefix("agent-os-").map(str::to_owned);
    let actual: BTreeMap<String, BTreeSet<String>> = metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|package| {
            // Development dependencies count: they erode boundaries too.
            let dependencies = package["dependencies"].as_array().unwrap();
            (
                ours(&package["name"]).expect("workspace crates are named agent-os-*"),
                dependencies.iter().filter_map(|d| ours(&d["name"])).collect(),
            )
        })
        .collect();
    let allowed = ALLOWED
        .iter()
        .map(|(name, deps)| (name.to_string(), deps.iter().map(|d| d.to_string()).collect()))
        .collect();
    assert_eq!(actual, allowed, "update ALLOWED only together with the architecture");
}
