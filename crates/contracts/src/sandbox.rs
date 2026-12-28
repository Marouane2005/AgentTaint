use crate::ContractVersion;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub type SandboxId = String;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkPolicy {
    #[default]
    DenyAll,
    /// Egress only through the mediating proxy at this address.
    ProxyOnly { address: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    pub memory_bytes: u64,
    pub max_processes: u32,
    pub cpu_millis_per_second: u32,
    pub wall_clock_ms: u64,
}

/// What a sandboxed program may reach. Every grant is explicit; unknown fields
/// are rejected so a misspelt restriction cannot be ignored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxSpec {
    pub contract_version: ContractVersion,
    pub agent_id: String,
    pub session_id: String,
    pub command: Vec<String>,
    pub working_dir: PathBuf,
    #[serde(default)]
    pub environment: Vec<(String, String)>,
    #[serde(default)]
    pub read_only_paths: Vec<PathBuf>,
    #[serde(default)]
    pub writable_paths: Vec<PathBuf>,
    #[serde(default)]
    pub network: NetworkPolicy,
    pub limits: ResourceLimits,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxStatus {
    Created,
    Constrained,
    Running,
    Exited,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxExit {
    /// `None` when the program was killed.
    pub code: Option<i32>,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SandboxError {
    /// The host cannot enforce part of the spec. Backends must report this
    /// rather than run with weaker isolation.
    #[error("cannot enforce: {0}")]
    Unenforceable(String),
    #[error("unknown sandbox {0}")]
    NotFound(SandboxId),
    #[error("sandbox backend failure: {0}")]
    Backend(String),
}

/// An isolation backend (process sandbox, microVM). `run` must refuse a
/// sandbox that has not been constrained.
pub trait SandboxBackend: Send {
    fn create(&mut self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError>;
    fn constrain(&mut self, id: &SandboxId) -> Result<(), SandboxError>;
    fn run(&mut self, id: &SandboxId) -> Result<SandboxExit, SandboxError>;
    fn inspect(&self, id: &SandboxId) -> Result<SandboxStatus, SandboxError>;
    fn destroy(&mut self, id: &SandboxId) -> Result<(), SandboxError>;
}
