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
mod probe;
mod proxy;
mod seccomp;
mod stage;

pub use probe::{Support, probe};
pub use stage::{STAGE_ARGUMENT, stage_main};

use agent_os_contracts::{
    NetworkPolicy, SandboxBackend, SandboxError, SandboxExit, SandboxId, SandboxSpec, SandboxStatus,
};
use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use proxy::HostRelay;
use rustix::io::{FdFlags, fcntl_setfd};
use rustix::pipe::{PipeFlags, pipe_with};
use stage::{Job, Mode};
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::path::{Component, Path, PathBuf};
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

struct Sandbox {
    spec: SandboxSpec,
    status: SandboxStatus,
}

/// The process sandbox, tier T1.
pub struct ProcessSandbox {
    helper: PathBuf,
    sandboxes: HashMap<SandboxId, Sandbox>,
    created: u64,
}

impl ProcessSandbox {
    /// `helper` is the `agenttaint-sandbox` program, or any program that calls
    /// [`stage_main`] when its first argument is [`STAGE_ARGUMENT`].
    pub fn new(helper: impl Into<PathBuf>) -> Self {
        Self { helper: helper.into(), sandboxes: HashMap::new(), created: 0 }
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
        let result = launch(&self.helper, &spec, Mode::Run);
        self.get(id)?.status = SandboxStatus::Exited;
        result
    }
}

impl SandboxBackend for ProcessSandbox {
    fn create(&mut self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        check(spec).map_err(|e| SandboxError::Backend(format!("invalid sandbox spec: {e}")))?;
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
        cpus(&spec)?;
        launch(&self.helper, &spec, Mode::Check)?;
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

/// Whole processors the program may use. Without a delegated cgroup, only
/// whole ones can be enforced: by pinning the process tree to that many.
fn cpus(spec: &SandboxSpec) -> Result<usize, SandboxError> {
    match spec.limits.cpu_millis_per_second {
        millis if millis > 0 && millis % 1000 == 0 => Ok((millis / 1000) as usize),
        millis => Err(SandboxError::Unenforceable(format!(
            "cpu_millis_per_second = {millis}: only whole processors (multiples of 1000) can be enforced"
        ))),
    }
}

/// Everything that can be judged without touching the host.
fn check(spec: &SandboxSpec) -> Result<(), String> {
    let text = |what: &str, value: &str| match value.contains('\0') {
        true => Err(format!("{what} contains a NUL byte")),
        false => Ok(()),
    };
    if spec.command.first().is_none_or(String::is_empty) {
        return Err("command is empty".into());
    }
    spec.command.iter().try_for_each(|word| text("command", word))?;
    for (name, value) in &spec.environment {
        if name.is_empty() || name.contains('=') {
            return Err(format!("environment variable name {name:?}"));
        }
        text("environment", name)?;
        text("environment", value)?;
    }
    for path in spec.read_only_paths.iter().chain(&spec.writable_paths).chain([&spec.working_dir]) {
        let mut components = path.components();
        let normal = components.next() == Some(Component::RootDir)
            && components.all(|c| matches!(c, Component::Normal(_)))
            && !path.as_os_str().as_encoded_bytes().contains(&0);
        if !normal {
            return Err(format!("{} is not an absolute, normalised path", path.display()));
        }
    }
    for path in spec.read_only_paths.iter().chain(&spec.writable_paths) {
        // Granting `/` grants everything, and the kernel's file systems would
        // show the host instead of the sandbox.
        let refused = path == Path::new("/")
            || ["/proc", "/sys", "/dev"].iter().any(|own| path.starts_with(own));
        if refused {
            return Err(format!("{} cannot be granted", path.display()));
        }
    }
    if let Some(path) = spec.read_only_paths.iter().find(|p| spec.writable_paths.contains(p)) {
        return Err(format!("{} is both read-only and writable", path.display()));
    }
    let limits = &spec.limits;
    if limits.memory_bytes == 0 || limits.max_processes == 0 || limits.wall_clock_ms == 0 {
        return Err("a limit is zero".into());
    }
    proxy_address(spec).map(drop)
}

fn proxy_address(spec: &SandboxSpec) -> Result<Option<SocketAddr>, String> {
    match &spec.network {
        NetworkPolicy::DenyAll => Ok(None),
        NetworkPolicy::ProxyOnly { address } => match address.parse::<SocketAddr>() {
            Ok(parsed) if parsed.port() != 0 => Ok(Some(parsed)),
            _ => Err(format!("proxy address {address:?} is not IP:PORT")),
        },
    }
}

/// Runs both stages and reports how it went.
fn launch(helper: &Path, spec: &SandboxSpec, mode: Mode) -> Result<Ending, SandboxError> {
    let backend = |what: &str, e: &dyn std::fmt::Display| {
        SandboxError::Backend(format!("cannot {what}: {e}"))
    };
    let address = proxy_address(spec).map_err(SandboxError::Backend)?;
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
