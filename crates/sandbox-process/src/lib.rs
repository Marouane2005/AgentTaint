//! Runs a program with only the files, network and resources its
//! [`SandboxSpec`] grants, enforced by the Linux kernel.
//!
//! The work is done by a helper program (`agenttaint-sandbox`) in two stages,
//! so nothing has to run between `fork` and `exec`. Stage 1 creates the
//! namespaces. Stage 2 is process 1 inside them: it builds the file system,
//! gives up every privilege, starts the program and waits for it.
//!
//! [`SandboxBackend::constrain`] performs that whole setup for the actual spec
//! and stops right before the program would start. What it accepts has been
//! enforced once; what the host cannot enforce is
//! [`SandboxError::Unenforceable`]. There is no weaker mode to fall back to.
#![cfg(target_os = "linux")]

mod filesystem;
mod mediate;
mod probe;
mod proxy;
mod seccomp;
mod stage;

pub use mediate::Mediation;
pub use probe::{Support, probe};
use serde::Serialize;
pub use stage::{STAGE_ARGUMENT, stage_main};

use agent_os_contracts::{
    SandboxBackend, SandboxError, SandboxExit, SandboxId, SandboxSpec, SandboxStatus,
};
use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use proxy::HostRelay;
use rustix::io::{FdFlags, fcntl_setfd};
use rustix::pipe::{PipeFlags, pipe_with};
use stage::{Job, Mode};
use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const POLL: Duration = Duration::from_millis(2);
/// The setup takes milliseconds. A host where it hangs cannot enforce it.
const SETUP_LIMIT: Duration = Duration::from_secs(10);

/// How a sandboxed program ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    Exited(i32),
    /// Killed by a signal, for example for exceeding a limit.
    Killed,
    /// Ran into `wall_clock_ms`, and was killed with everything it started.
    TimedOut,
}

/// The rules a program runs under. They are the same in every tier: each puts
/// this sandbox inside its own.
#[derive(Debug, Serialize)]
pub struct Rules<'a> {
    /// Paths in the sandbox. Not all of them exist on every host.
    pub readable: Vec<&'a Path>,
    pub writable: Vec<&'a Path>,
    /// The only address it can connect to.
    pub connect: Option<SocketAddr>,
    /// Every other system call fails.
    pub system_calls: BTreeSet<&'static str>,
}

/// What `spec` turns into. Enforces nothing.
pub fn rules(spec: &SandboxSpec) -> Result<Rules<'_>, String> {
    spec.validate()?;
    Ok(Rules {
        readable: filesystem::readable(spec),
        writable: filesystem::writable(spec),
        connect: spec.proxy_address()?,
        system_calls: seccomp::allowed_calls(),
    })
}

struct Sandbox {
    spec: SandboxSpec,
    status: SandboxStatus,
}

/// The process sandbox, tier T1.
pub struct ProcessSandbox {
    helper: PathBuf,
    mediation: Option<Mediation>,
    sandboxes: HashMap<SandboxId, Sandbox>,
    created: u64,
}

impl ProcessSandbox {
    /// `helper` is the `agenttaint-sandbox` program, or any program that calls
    /// [`stage_main`] when its first argument is [`STAGE_ARGUMENT`].
    pub fn new(helper: impl Into<PathBuf>) -> Self {
        Self { helper: helper.into(), mediation: None, sandboxes: HashMap::new(), created: 0 }
    }

    /// Has every access to a granted file decided. Without this, the grants of
    /// the spec are all there is to it.
    #[must_use]
    pub fn with_mediation(mut self, mediation: Mediation) -> Self {
        self.mediation = Some(mediation);
        self
    }

    fn get(&mut self, id: &SandboxId) -> Result<&mut Sandbox, SandboxError> {
        self.sandboxes.get_mut(id).ok_or_else(|| SandboxError::NotFound(id.clone()))
    }

    /// [`SandboxBackend::run`], telling a timeout from other ways to be killed.
    pub fn run_to_end(&mut self, id: &SandboxId) -> Result<Ending, SandboxError> {
        let sandbox = self.get(id)?;
        if sandbox.status != SandboxStatus::Constrained {
            return Err(SandboxError::Backend(format!(
                "sandbox {id} is {:?}, not constrained; refusing to run it",
                sandbox.status
            )));
        }
        sandbox.status = SandboxStatus::Running;
        let spec = sandbox.spec.clone();
        let result = launch(&self.helper, &spec, self.mediation.as_ref(), Mode::Run);
        self.get(id)?.status = SandboxStatus::Exited;
        result
    }
}

impl SandboxBackend for ProcessSandbox {
    fn create(&mut self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        spec.validate().map_err(|e| SandboxError::Backend(format!("invalid sandbox spec: {e}")))?;
        self.created += 1;
        let id = format!("process-{}-{}", std::process::id(), self.created);
        let sandbox = Sandbox { spec: spec.clone(), status: SandboxStatus::Created };
        self.sandboxes.insert(id.clone(), sandbox);
        Ok(id)
    }

    fn constrain(&mut self, id: &SandboxId) -> Result<(), SandboxError> {
        let sandbox = self.get(id)?;
        if sandbox.status != SandboxStatus::Created {
            return Err(SandboxError::Backend(format!("sandbox {id} was already constrained")));
        }
        let spec = sandbox.spec.clone();
        spec.whole_processors()?;
        launch(&self.helper, &spec, self.mediation.as_ref(), Mode::Check)?;
        self.get(id)?.status = SandboxStatus::Constrained;
        Ok(())
    }

    fn run(&mut self, id: &SandboxId) -> Result<SandboxExit, SandboxError> {
        self.run_to_end(id).map(|ending| SandboxExit {
            code: match ending {
                Ending::Exited(code) => Some(code),
                Ending::Killed | Ending::TimedOut => None,
            },
        })
    }

    fn inspect(&self, id: &SandboxId) -> Result<SandboxStatus, SandboxError> {
        self.sandboxes.get(id).map(|s| s.status).ok_or_else(|| SandboxError::NotFound(id.clone()))
    }

    fn destroy(&mut self, id: &SandboxId) -> Result<(), SandboxError> {
        // Namespaces and mounts are gone as soon as `run` returns.
        self.sandboxes.remove(id).map(drop).ok_or_else(|| SandboxError::NotFound(id.clone()))
    }
}

/// Runs both stages and reports how it went.
fn launch(
    helper: &Path,
    spec: &SandboxSpec,
    mediation: Option<&Mediation>,
    mode: Mode,
) -> Result<Ending, SandboxError> {
    let backend = |what: &str, e: &dyn std::fmt::Display| {
        SandboxError::Backend(format!("cannot {what}: {e}"))
    };
    let address = spec.proxy_address().map_err(SandboxError::Backend)?;
    let relay = address
        .map(HostRelay::start)
        .transpose()
        .map_err(|e| backend("reach the proxy from the sandbox", &e))?;
    let (reports, report) =
        pipe_with(PipeFlags::CLOEXEC).map_err(|e| backend("create a pipe", &e))?;
    // Stage 2 finds the pipe by number and closes every other descriptor.
    fcntl_setfd(&report, FdFlags::empty()).map_err(|e| backend("pass on a pipe", &e))?;
    let job = Job {
        spec: spec.clone(),
        mode,
        report: report.as_raw_fd(),
        launcher: std::process::id(),
        proxy_socket: relay.as_ref().map(|r| r.socket().to_owned()),
        mediation: mediation.cloned(),
    };
    let job = serde_json::to_string(&job).map_err(|e| backend("describe the job", &e))?;
    let mut command = Command::new(helper);
    command.args([STAGE_ARGUMENT, "1"]).env_clear().env(stage::JOB_VARIABLE, job);
    if mode == Mode::Check {
        command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    }
    let started = Instant::now();
    let mut child =
        command.spawn().map_err(|e| backend(&format!("start {}", helper.display()), &e))?;
    drop(report);
    let limit = match mode {
        Mode::Check => SETUP_LIMIT,
        Mode::Run => Duration::from_millis(spec.limits.wall_clock_ms),
    };
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if started.elapsed() < limit => std::thread::sleep(POLL),
            other => {
                kill_tree(&mut child);
                timed_out = other.is_ok();
                break;
            }
        }
    }
    let said = read_available(reports.into())
        .map_err(|e| backend("read the result of the sandbox", &e))?;
    let find = |key: &str| said.lines().find_map(|l| l.strip_prefix(key));
    if let Some(reason) = find("unenforceable ") {
        return Err(SandboxError::Unenforceable(reason.to_owned()));
    }
    if let Some(reason) = find("failed ") {
        return Err(SandboxError::Backend(reason.to_owned()));
    }
    if find("ready").is_none() && (mode == Mode::Check || !timed_out) {
        return Err(SandboxError::Unenforceable("the setup did not finish".into()));
    }
    if timed_out {
        return Ok(Ending::TimedOut);
    }
    Ok(match find("exit ").and_then(|code| code.parse().ok()) {
        Some(code) => Ending::Exited(code),
        None if mode == Mode::Check => Ending::Exited(0),
        None => Ending::Killed,
    })
}

/// Kills stage 1, stage 2 and with it everything in the pid namespace: the
/// kernel ends all of it when its process 1 dies.
fn kill_tree(child: &mut Child) {
    // Stage 1 first, so that it cannot start stage 2 after the group was
    // killed. It is reaped last, so that its id still names this group.
    let _ = child.kill();
    if let Ok(group) = i32::try_from(child.id()) {
        let _ = killpg(Pid::from_raw(group), Signal::SIGKILL);
    }
    let _ = child.wait();
}

/// What is in the pipe now. Never waits for a writer that is still around.
fn read_available(mut pipe: File) -> std::io::Result<String> {
    rustix::io::ioctl_fionbio(&pipe, true)?;
    let mut said = Vec::new();
    match pipe.read_to_end(&mut said) {
        Err(e) if e.kind() != std::io::ErrorKind::WouldBlock => Err(e),
        _ => Ok(String::from_utf8_lossy(&said).into_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::CommandExt;

    #[test]
    fn killing_a_tree_reaches_grandchildren_without_namespaces() {
        let mut child = Command::new("sh")
            .args(["-c", "sleep 98760.25 & echo $!; wait"])
            .stdout(Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let mut line = [0; 16];
        let read = child.stdout.as_mut().unwrap().read(&mut line).unwrap();
        let grandchild: i32 = String::from_utf8_lossy(&line[..read]).trim().parse().unwrap();
        kill_tree(&mut child);
        let gone = (0..500).any(|_| {
            std::thread::sleep(POLL);
            let state = std::fs::read_to_string(format!("/proc/{grandchild}/stat"));
            state.map_or(true, |s| s.contains(") Z "))
        });
        assert!(gone, "{grandchild} survived");
    }
}
