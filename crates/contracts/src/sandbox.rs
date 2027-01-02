use crate::ContractVersion;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};

pub type SandboxId = String;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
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

impl SandboxSpec {
    /// Everything that can be judged without touching the host. Every backend
    /// asks this first.
    pub fn validate(&self) -> Result<(), String> {
        let text = |what: &str, value: &str| match value.contains('\0') {
            true => Err(format!("{what} contains a NUL byte")),
            false => Ok(()),
        };
        if self.command.first().is_none_or(String::is_empty) {
            return Err("command is empty".into());
        }
        self.command.iter().try_for_each(|word| text("command", word))?;
        for (name, value) in &self.environment {
            if name.is_empty() || name.contains('=') {
                return Err(format!("environment variable name {name:?}"));
            }
            text("environment", name)?;
            text("environment", value)?;
        }
        let granted = || self.read_only_paths.iter().chain(&self.writable_paths);
        for path in granted().chain([&self.working_dir]) {
            let mut components = path.components();
            let normal = components.next() == Some(Component::RootDir)
                && components.all(|c| matches!(c, Component::Normal(_)))
                && !path.as_os_str().as_encoded_bytes().contains(&0);
            if !normal {
                return Err(format!("{} is not an absolute, normalised path", path.display()));
            }
        }
        for path in granted() {
            // Granting `/` grants everything, and the kernel's file systems would
            // show the host instead of the sandbox.
            let refused = path == Path::new("/")
                || ["/proc", "/sys", "/dev"].iter().any(|own| path.starts_with(own));
            if refused {
                return Err(format!("{} cannot be granted", path.display()));
            }
        }
        if let Some(path) = self.read_only_paths.iter().find(|p| self.writable_paths.contains(p)) {
            return Err(format!("{} is both read-only and writable", path.display()));
        }
        let limits = &self.limits;
        if limits.memory_bytes == 0 || limits.max_processes == 0 || limits.wall_clock_ms == 0 {
            return Err("a limit is zero".into());
        }
        self.proxy_address().map(drop)
    }

    /// The one address the program may connect to, if there is one.
    pub fn proxy_address(&self) -> Result<Option<SocketAddr>, String> {
        match &self.network {
            NetworkPolicy::DenyAll => Ok(None),
            NetworkPolicy::ProxyOnly { address } => match address.parse::<SocketAddr>() {
                Ok(parsed) if parsed.port() != 0 => Ok(Some(parsed)),
                _ => Err(format!("proxy address {address:?} is not IP:PORT")),
            },
        }
    }

    /// Whole processors the program may use, for backends that can only give
    /// it whole ones.
    pub fn whole_processors(&self) -> Result<usize, SandboxError> {
        match self.limits.cpu_millis_per_second {
            millis if millis > 0 && millis % 1000 == 0 => Ok((millis / 1000) as usize),
            millis => Err(SandboxError::Unenforceable(format!(
                "cpu_millis_per_second = {millis}: only whole processors (multiples of 1000) can be enforced"
            ))),
        }
    }
}

/// What a sandboxed program is about to do to a file. A sandbox that mediates
/// files asks this before it lets the program do it, and the answer is `true`
/// or `false`. Paths are absolute, without links, and spelled as on the host.
///
/// An access that was allowed counts as done. So the sandbox does not ask about
/// one that would fail, and ends the program if old content is still there that
/// an allowed access should have emptied or replaced.
///
/// Both sides first send a line with their [`ContractVersion`]. Then each
/// question and each answer is a line of JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FileAccess {
    /// `sha256` is missing for a folder or a link, whose content is names, and
    /// for a file that is too large to follow.
    Read {
        path: String,
        sha256: Option<String>,
    },
    /// `sha256` is of what the file holds before, and `emptied` says that none
    /// of it stays.
    Write {
        path: String,
        sha256: Option<String>,
        emptied: bool,
    },
    /// A new file or folder, or a link that leads to `target`.
    Create {
        path: String,
        target: Option<String>,
    },
    Remove {
        path: String,
    },
    /// Whatever has the new name is replaced.
    Rename {
        from: String,
        to: String,
    },
    /// A second name for the same file.
    Link {
        from: String,
        to: String,
        sha256: Option<String>,
    },
}

impl FileAccess {
    /// Files with more bytes are not followed: they count as untrusted.
    pub const MAX_BYTES: u64 = 64 << 20;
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
