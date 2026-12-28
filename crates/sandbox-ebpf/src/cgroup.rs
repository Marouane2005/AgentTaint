//! The control group of one sandbox: what the programs recognise it by, and
//! limits on all of its processes together.

use agent_os_contracts::{ResourceLimits, SandboxError};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const ROOT: &str = "/sys/fs/cgroup";
const PREFIX: &str = "agenttaint-";
const CONTROLLERS: [&str; 3] = ["cpu", "memory", "pids"];
/// What the process sandbox itself uses, on top of the program's memory.
const OWN_MEMORY: u64 = 16 << 20;
/// The launcher and the two stages of the process sandbox.
const OWN_TASKS: u32 = 3;
/// Threads of the relays on both sides of the sandbox, for 32 connections.
const RELAY_TASKS: u32 = 2 * (1 + 2 * 32);
const CPU_PERIOD_US: u64 = 100_000;

fn cannot(what: impl std::fmt::Display) -> impl FnOnce(std::io::Error) -> SandboxError {
    move |e| SandboxError::Unenforceable(format!("{what}: {e}"))
}

pub(crate) struct Cgroup {
    path: PathBuf,
}

impl Cgroup {
    /// `name` must be new. The group is removed when this is dropped, with
    /// everything still in it.
    pub fn create(
        name: &str,
        limits: &ResourceLimits,
        relayed: bool,
    ) -> Result<Self, SandboxError> {
        let parent = parent()?;
        remove_abandoned(&parent);
        let path = parent.join(format!("{PREFIX}{name}"));
        fs::create_dir(&path).map_err(cannot(format!("create {}", path.display())))?;
        let group = Self { path };
        let tasks = limits.max_processes.saturating_add(OWN_TASKS).saturating_add(if relayed {
            RELAY_TASKS
        } else {
            0
        });
        let quota = u64::from(limits.cpu_millis_per_second) * CPU_PERIOD_US / 1000;
        for (file, value) in [
            ("memory.max", limits.memory_bytes.saturating_add(OWN_MEMORY).to_string()),
            ("memory.oom.group", "1".into()),
            ("pids.max", tasks.to_string()),
            ("cpu.max", format!("{quota} {CPU_PERIOD_US}")),
        ] {
            fs::write(group.path.join(file), &value)
                .map_err(cannot(format!("set {file} to {value}")))?;
        }
        match fs::write(group.path.join("memory.swap.max"), "0") {
            // A kernel without swap accounting has no swap to limit here.
            Err(e) if e.kind() != ErrorKind::NotFound => Err(cannot("forbid swapping")(e)),
            _ => Ok(group),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// What the kernel calls this group.
    pub fn id(&self) -> Result<u64, SandboxError> {
        fs::metadata(&self.path).map(|m| m.ino()).map_err(cannot("identify the control group"))
    }

    /// Ends every process in the group.
    pub fn kill(&self) -> Result<(), SandboxError> {
        fs::write(self.path.join("cgroup.kill"), "1").map_err(cannot("kill the control group"))?;
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(5) {
            let state = fs::read_to_string(self.path.join("cgroup.events"))
                .map_err(cannot("watch the control group"))?;
            if state.contains("populated 0") {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        Err(SandboxError::Backend(format!("{} did not become empty", self.path.display())))
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        let _ = self.kill();
        let _ = fs::remove_dir(&self.path);
    }
}

/// The closest group above this process that hands the needed controllers to
/// its children, so that limits which apply to the caller also apply here.
fn parent() -> Result<PathBuf, SandboxError> {
    let own = fs::read_to_string("/proc/self/cgroup").map_err(cannot("read the control group"))?;
    let own = own.lines().find_map(|line| line.strip_prefix("0::/")).ok_or_else(|| {
        SandboxError::Unenforceable("this host does not use version 2 of control groups".into())
    })?;
    let own = Path::new(ROOT).join(own);
    own.ancestors()
        .take_while(|group| group.starts_with(ROOT))
        .find(|group| {
            let passed_on =
                fs::read_to_string(group.join("cgroup.subtree_control")).unwrap_or_default();
            CONTROLLERS.iter().all(|name| passed_on.split_whitespace().any(|c| c == *name))
        })
        .map(Path::to_owned)
        .ok_or_else(|| {
            SandboxError::Unenforceable(format!(
                "no control group above {} passes on cpu, memory and pids",
                own.display()
            ))
        })
}

/// A launcher that was killed leaves its empty group behind.
fn remove_abandoned(parent: &Path) {
    for entry in fs::read_dir(parent).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let launcher = name.to_str().and_then(|n| n.strip_prefix(PREFIX)?.split('-').next());
        if launcher.is_some_and(|pid| !Path::new("/proc").join(pid).exists()) {
            // Fails, as it should, if anything is still running in it.
            let _ = fs::remove_dir(entry.path());
        }
    }
}
