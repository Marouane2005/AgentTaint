//! Sandbox specs. Nothing is started: a spec is judged first.
#![no_main]

use agent_os_contracts::{SandboxBackend, SandboxSpec};
use agent_os_sandbox_process::ProcessSandbox;
use libfuzzer_sys::fuzz_target;
use std::path::{Component, Path};

fuzz_target!(|input: &[u8]| {
    let Ok(spec) = serde_json::from_slice::<SandboxSpec>(input) else { return };
    if ProcessSandbox::new("/nowhere").create(&spec).is_ok() {
        for path in spec.read_only_paths.iter().chain(&spec.writable_paths) {
            assert!(path.is_absolute() && path != Path::new("/"));
            assert!(!path.components().any(|c| c == Component::ParentDir));
        }
    }
});
