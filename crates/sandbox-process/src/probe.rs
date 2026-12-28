//! Finds out what this host can enforce by doing it in a throwaway process.

use crate::filesystem::restrict_access;
use crate::seccomp::restrict_calls;
use crate::stage::{STAGE_ARGUMENT, Step, enter_namespaces};
use agent_os_contracts::{ContractVersion, NetworkPolicy, ResourceLimits, SandboxSpec};
use nix::sched::CloneFlags;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Stdio};

const NAMESPACES: &[(&str, CloneFlags)] = &[
    ("cgroup_namespace", CloneFlags::CLONE_NEWCGROUP),
    ("ipc_namespace", CloneFlags::CLONE_NEWIPC),
    ("mount_namespace", CloneFlags::CLONE_NEWNS),
    ("network_namespace", CloneFlags::CLONE_NEWNET),
    ("pid_namespace", CloneFlags::CLONE_NEWPID),
    ("user_namespace", CloneFlags::empty()),
    ("uts_namespace", CloneFlags::CLONE_NEWUTS),
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Support {
    pub available: bool,
    /// The Landlock version, or why the feature is not available.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// Tries every kernel feature the sandbox needs. A sandbox can still turn out
/// to be unenforceable when all are available; `constrain` has the last word.
pub fn probe(helper: &Path) -> BTreeMap<&'static str, Support> {
    let names = NAMESPACES.iter().map(|(name, _)| *name).chain(["landlock", "seccomp"]);
    names
        .map(|name| {
            let result = Command::new(helper)
                .args([STAGE_ARGUMENT, "probe", name])
                .env_clear()
                .stdin(Stdio::null())
                .output();
            let support = match result {
                Ok(output) => Support {
                    available: output.status.success(),
                    detail: String::from_utf8_lossy(&output.stdout).trim().to_owned(),
                },
                Err(error) => Support { available: false, detail: error.to_string() },
            };
            (name, support)
        })
        .collect()
}

/// Runs in the throwaway process.
pub(crate) fn try_feature(name: &str) -> Step<()> {
    if let Some((_, flag)) = NAMESPACES.iter().find(|(known, _)| *known == name) {
        return enter_namespaces(*flag);
    }
    match name {
        "landlock" => {
            println!("ABI {}", restrict_access(&nothing_granted(), None)?);
            Ok(())
        }
        "seccomp" => {
            nix::sys::prctl::set_no_new_privs().map_err(|e| e.to_string())?;
            restrict_calls(false)
        }
        _ => Err(format!("unknown feature {name}")),
    }
}

fn nothing_granted() -> SandboxSpec {
    SandboxSpec {
        contract_version: ContractVersion::CURRENT,
        agent_id: String::new(),
        session_id: String::new(),
        command: Vec::new(),
        working_dir: "/".into(),
        environment: Vec::new(),
        read_only_paths: Vec::new(),
        writable_paths: Vec::new(),
        network: NetworkPolicy::DenyAll,
        limits: ResourceLimits {
            memory_bytes: 0,
            max_processes: 0,
            cpu_millis_per_second: 0,
            wall_clock_ms: 0,
        },
    }
}
