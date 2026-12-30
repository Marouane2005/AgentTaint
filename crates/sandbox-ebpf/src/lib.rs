//! A second enforcement layer around the process sandbox, tier T2.
//!
//! The process sandbox (`agenttaint-sandbox`) runs unchanged, as the calling
//! user, inside a control group of its own. Kernel programs bound to that
//! group check every file it opens and every socket it connects against the
//! spec once more. They do not depend on the namespaces, so they still hold
//! for a program that got out of them. The group limits all processes of the
//! sandbox together, and whatever any layer refuses is reported with the agent
//! and session it belongs to.
//!
//! With a policy, the kernel programs also refuse what its rules refuse, as far
//! as they can decide it. These rules can change while the program runs.
//!
//! This needs root and a kernel with BPF LSM. Without them the answer is
//! [`SandboxError::Unenforceable`]; it never falls back to the first layer.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![forbid(unsafe_code)]

mod cgroup;
mod policy;
mod programs;
mod stage;

pub use policy::{LoadedPolicy, RefusedPolicy};
pub use stage::{STAGE_ARGUMENT, stage_main};

use agent_os_contracts::{
    SandboxBackend, SandboxError, SandboxExit, SandboxId, SandboxSpec, SandboxStatus,
};
use cgroup::Cgroup;
use nix::errno::Errno;
use policy::{Compiled, PolicyFile};
use programs::{Programs, Raw};
use serde::Serialize;
use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::NamedTempFile;

const POLL: Duration = Duration::from_millis(5);
/// The process sandbox keeps the time itself. This ends one that no longer
/// does; setting it up twice takes at most this long.
const GRACE: Duration = Duration::from_secs(25);

/// Something the sandboxed program tried and was refused, by any layer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Denial {
    pub agent_id: String,
    pub session_id: String,
    pub timestamp_ms: u64,
    /// Process id on the host.
    pub pid: u32,
    /// Name the process gave itself; it can be anything.
    pub program: String,
    /// The system call.
    pub call: String,
    pub error: String,
    /// The file, in the first 255 bytes. Where a link led somewhere else, this
    /// can be the link.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<SocketAddr>,
    /// The rule of the policy that refused it, if it was one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// The version of the policy with that rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<u64>,
}

/// What the sandbox reports while it runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Report {
    Denied(Denial),
    /// This many denials came too fast to be kept.
    Lost(u64),
    /// From now on, the kernel enforces these rules.
    Policy(LoadedPolicy),
    /// The policy was changed, and the change does not count.
    PolicyRefused(RefusedPolicy),
}

/// Called with each report as it comes in.
pub type Reporter = Box<dyn FnMut(&Report) + Send>;

/// The account sandboxed programs run under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct User {
    pub uid: u32,
    pub gid: u32,
}

struct Enforced {
    // Dropped first, so that nothing in the group outlives its programs.
    cgroup: Cgroup,
    programs: Programs,
    policy: Option<PolicyFile>,
    /// The spec as the process sandbox gets it.
    spec: NamedTempFile,
}

struct Sandbox {
    spec: SandboxSpec,
    status: SandboxStatus,
    enforced: Option<Enforced>,
}

pub struct EbpfSandbox {
    process_sandbox: PathBuf,
    helper: PathBuf,
    user: User,
    report: Reporter,
    policy: Option<PathBuf>,
    sandboxes: HashMap<SandboxId, Sandbox>,
    created: u64,
}

impl EbpfSandbox {
    /// `process_sandbox` is the `agenttaint-sandbox` program. `helper` is the
    /// `agenttaint-sandbox-ebpf` program, or any program that calls
    /// [`stage_main`] when its first argument is [`STAGE_ARGUMENT`].
    pub fn new(
        process_sandbox: impl Into<PathBuf>,
        helper: impl Into<PathBuf>,
        user: User,
        report: Reporter,
    ) -> Self {
        Self {
            process_sandbox: process_sandbox.into(),
            helper: helper.into(),
            user,
            report,
            policy: None,
            sandboxes: HashMap::new(),
            created: 0,
        }
    }

    /// Enforces the rules in this file as well, as far as the kernel can. When
    /// another file takes its place, that one counts for programs that already
    /// run.
    #[must_use]
    pub fn with_policy(mut self, file: impl Into<PathBuf>) -> Self {
        self.policy = Some(file.into());
        self
    }

    fn get(&mut self, id: &SandboxId) -> Result<&mut Sandbox, SandboxError> {
        self.sandboxes.get_mut(id).ok_or_else(|| SandboxError::NotFound(id.clone()))
    }

    fn enforce(&self, id: &str, spec: &SandboxSpec) -> Result<Enforced, SandboxError> {
        if !nix::unistd::geteuid().is_root() {
            return Err(SandboxError::Unenforceable(
                "loading kernel programs needs root; the sandboxed program does not get it".into(),
            ));
        }
        if self.user.uid == 0 || self.user.gid == 0 {
            return Err(SandboxError::Unenforceable(
                "root in the sandbox could undo it; choose another user".into(),
            ));
        }
        let proxy = spec.proxy_address().map_err(SandboxError::Backend)?;
        let cgroup = Cgroup::create(id, &spec.limits, proxy.is_some())?;
        let programs = Programs::load(
            cgroup.path(),
            cgroup.id()?,
            &spec.read_only_paths,
            &spec.writable_paths,
            proxy,
            self.policy.is_some(),
        )?;
        let spec = self.write_spec(spec).map_err(backend("write the spec"))?;
        Ok(Enforced { cgroup, programs, policy: None, spec })
    }

    /// The process sandbox pins to whole processors; the group takes care of
    /// fractions.
    fn write_spec(&self, spec: &SandboxSpec) -> std::io::Result<NamedTempFile> {
        let mut spec = spec.clone();
        spec.limits.cpu_millis_per_second =
            spec.limits.cpu_millis_per_second.div_ceil(1000).saturating_mul(1000);
        let mut file = NamedTempFile::new()?;
        serde_json::to_writer(&mut file, &spec)?;
        file.flush()?;
        std::os::unix::fs::fchown(file.as_file(), Some(self.user.uid), Some(self.user.gid))?;
        Ok(file)
    }

    /// Starts `command` in the group, as the user.
    fn enter(&self, group: &Path, command: &[&std::ffi::OsStr]) -> Command {
        let mut enter = Command::new(&self.helper);
        enter
            .args([STAGE_ARGUMENT, "enter"])
            .arg(group)
            .args([self.user.uid, self.user.gid, std::process::id()].map(|n| n.to_string()))
            .args(command)
            .env_clear();
        enter
    }

    /// Tries what must fail. That the programs could be attached does not prove
    /// that the kernel asks them.
    fn prove(&self, enforced: &mut Enforced) -> Result<(), SandboxError> {
        let group = enforced.cgroup.path();
        let tries = [self.helper.as_os_str(), STAGE_ARGUMENT.as_ref(), "try".as_ref()];
        let output = self
            .enter(group, &[&tries[..], &[group.as_os_str()]].concat())
            .stdin(Stdio::null())
            .output()
            .map_err(backend("start the helper program"))?;
        if output.status.success() {
            return Ok(());
        }
        let reason = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let refused: Vec<_> = enforced
            .programs
            .denials()
            .into_iter()
            .map(|raw| if raw.path.is_empty() { format!("call {}", raw.call) } else { raw.path })
            .collect();
        let lost = enforced.programs.lost();
        let refused = if !refused.is_empty() {
            format!("; the kernel refused {}", refused.join(", "))
        } else if lost == 0 {
            "; the kernel recorded no refusal".into()
        } else {
            format!("; {lost} refusals were lost")
        };
        let last = match enforced.programs.last_open() {
            Some((path, opens, true)) => {
                format!("; the last open was {path}, refused, after {opens} opens")
            }
            Some((path, opens, false)) => {
                format!("; the last open was {path}, allowed, after {opens} opens")
            }
            None => "; the last open was not recorded".into(),
        };
        Err(SandboxError::Unenforceable(format!(
            "the kernel programs have no effect: {reason}{refused}{last}"
        )))
    }

    fn check(&self, enforced: &mut Enforced) -> Result<(), SandboxError> {
        let spec = enforced.spec.path().as_os_str();
        let check = [self.process_sandbox.as_os_str(), "check".as_ref(), "--spec".as_ref(), spec];
        let output = self
            .enter(enforced.cgroup.path(), &check)
            .stdin(Stdio::null())
            .output()
            .map_err(backend("start the process sandbox"))?;
        if output.status.success() {
            return Ok(());
        }
        let reason = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let refused: Vec<_> = enforced
            .programs
            .denials()
            .into_iter()
            .map(|raw| if raw.path.is_empty() { format!("call {}", raw.call) } else { raw.path })
            .collect();
        let refused = if refused.is_empty() {
            String::new()
        } else {
            format!("; the kernel refused {}", refused.join(", "))
        };
        let lost = enforced.programs.lost();
        let lost = if lost == 0 { String::new() } else { format!("; {lost} refusals were lost") };
        Err(SandboxError::Unenforceable(format!(
            "the process sandbox refused: {reason}{refused}{lost}"
        )))
    }

    /// Runs the program and returns the exit code of the process sandbox.
    /// `None` means it was killed.
    fn launch(
        &mut self,
        spec: &SandboxSpec,
        enforced: &mut Enforced,
    ) -> Result<Option<i32>, SandboxError> {
        let path = enforced.spec.path().as_os_str();
        let run = [self.process_sandbox.as_os_str(), "run".as_ref(), "--spec".as_ref(), path];
        let mut child = self
            .enter(enforced.cgroup.path(), &run)
            .spawn()
            .map_err(backend("start the process sandbox"))?;
        let limit = Duration::from_millis(spec.limits.wall_clock_ms).saturating_add(GRACE);
        let started = Instant::now();
        let status = loop {
            self.pass_on(spec, &mut enforced.programs);
            self.follow(spec, enforced);
            match child.try_wait().map_err(backend("wait for the process sandbox"))? {
                Some(status) => break status,
                None if started.elapsed() > limit => {
                    enforced.cgroup.kill()?;
                    break child.wait().map_err(backend("wait for the process sandbox"))?;
                }
                None => std::thread::sleep(POLL),
            }
        };
        enforced.cgroup.kill()?;
        self.pass_on(spec, &mut enforced.programs);
        let lost = enforced.programs.lost();
        if lost > 0 {
            (self.report)(&Report::Lost(lost));
        }
        // The two codes with which the process sandbox says it killed the
        // program.
        Ok(status.code().filter(|code| !matches!(code, 124 | 137)))
    }

    fn pass_on(&mut self, spec: &SandboxSpec, programs: &mut Programs) {
        for raw in programs.denials() {
            let rule = programs.rules.as_ref().and_then(|rules| rules.name(raw.slot, raw.rule));
            (self.report)(&Report::Denied(describe(spec, raw, rule)));
        }
    }

    /// Takes over a policy that was changed.
    fn follow(&mut self, spec: &SandboxSpec, enforced: &mut Enforced) {
        let change = enforced.policy.as_mut().and_then(PolicyFile::changed);
        let Some(change) = change else { return };
        let refused = |reason, version| {
            let (agent_id, session_id) = (spec.agent_id.clone(), spec.session_id.clone());
            Report::PolicyRefused(RefusedPolicy { agent_id, session_id, reason, version })
        };
        let loaded = change.and_then(|new| load_rules(spec, &mut enforced.programs, new));
        let version = enforced.programs.rules.as_ref().map_or(0, policy::Rules::version);
        (self.report)(&loaded.unwrap_or_else(|reason| refused(reason, version)));
    }
}

impl SandboxBackend for EbpfSandbox {
    fn create(&mut self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        self.created += 1;
        let id = format!("{}-{}", std::process::id(), self.created);
        let sandbox =
            Sandbox { spec: spec.clone(), status: SandboxStatus::Created, enforced: None };
        self.sandboxes.insert(id.clone(), sandbox);
        Ok(id)
    }

    fn constrain(&mut self, id: &SandboxId) -> Result<(), SandboxError> {
        let sandbox = self.get(id)?;
        if sandbox.status != SandboxStatus::Created {
            return Err(SandboxError::Backend(format!("sandbox {id} was already constrained")));
        }
        let spec = sandbox.spec.clone();
        let mut enforced = self.enforce(id, &spec)?;
        self.prove(&mut enforced)?;
        self.check(&mut enforced)?;
        // What the attempts above were refused is not the program's doing.
        enforced.programs.denials();
        // Last, because the rules may refuse what these attempts need.
        if let Some(path) = &self.policy {
            let unusable = |e| SandboxError::Unenforceable(format!("the policy: {e}"));
            let (file, compiled) = PolicyFile::open(path, &spec.agent_id).map_err(unusable)?;
            enforced.policy = Some(file);
            let loaded = load_rules(&spec, &mut enforced.programs, compiled).map_err(unusable)?;
            (self.report)(&loaded);
        }
        let sandbox = self.get(id)?;
        sandbox.enforced = Some(enforced);
        sandbox.status = SandboxStatus::Constrained;
        Ok(())
    }

    fn run(&mut self, id: &SandboxId) -> Result<SandboxExit, SandboxError> {
        let sandbox = self.get(id)?;
        let Some(mut enforced) = sandbox.enforced.take() else {
            return Err(SandboxError::Backend(format!(
                "sandbox {id} is {:?}, not constrained; refusing to run it",
                sandbox.status
            )));
        };
        sandbox.status = SandboxStatus::Running;
        let spec = sandbox.spec.clone();
        let result = self.launch(&spec, &mut enforced);
        self.get(id)?.status = SandboxStatus::Exited;
        result.map(|code| SandboxExit { code })
    }

    fn inspect(&self, id: &SandboxId) -> Result<SandboxStatus, SandboxError> {
        self.sandboxes.get(id).map(|s| s.status).ok_or_else(|| SandboxError::NotFound(id.clone()))
    }

    fn destroy(&mut self, id: &SandboxId) -> Result<(), SandboxError> {
        self.sandboxes.remove(id).map(drop).ok_or_else(|| SandboxError::NotFound(id.clone()))
    }
}

fn backend(what: &str) -> impl FnOnce(std::io::Error) -> SandboxError {
    move |e| SandboxError::Backend(format!("cannot {what}: {e}"))
}

fn load_rules(
    spec: &SandboxSpec,
    programs: &mut Programs,
    (rules, sha256): Compiled,
) -> Result<Report, String> {
    let loaded = programs.rules.as_mut().ok_or("no programs for it are loaded")?;
    let version = loaded.replace(&rules).map_err(|e| format!("load the rules: {e}"))?;
    Ok(Report::Policy(LoadedPolicy {
        agent_id: spec.agent_id.clone(),
        session_id: spec.session_id.clone(),
        version,
        sha256,
        rules: rules.placements,
    }))
}

fn describe(spec: &SandboxSpec, raw: Raw, rule: Option<(String, u64)>) -> Denial {
    let (rule, policy_version) = rule.unzip();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    Denial {
        agent_id: spec.agent_id.clone(),
        session_id: spec.session_id.clone(),
        timestamp_ms: now.as_millis() as u64,
        pid: raw.pid,
        program: raw.program,
        call: call_name(i64::from(raw.call)),
        // Debug prints the name, such as EACCES.
        error: format!("{:?}", Errno::from_raw(raw.error)),
        path: raw.path,
        address: raw.address,
        rule,
        policy_version,
    }
}

/// Names for the calls that matter in a report; the rest go by number.
fn call_name(call: i64) -> String {
    let known = [
        (libc::SYS_bpf, "bpf"),
        (libc::SYS_chroot, "chroot"),
        (libc::SYS_connect, "connect"),
        (libc::SYS_creat, "creat"),
        (libc::SYS_execve, "execve"),
        (libc::SYS_execveat, "execveat"),
        (libc::SYS_init_module, "init_module"),
        (libc::SYS_finit_module, "finit_module"),
        (libc::SYS_io_uring_setup, "io_uring_setup"),
        (libc::SYS_keyctl, "keyctl"),
        (libc::SYS_kill, "kill"),
        (libc::SYS_link, "link"),
        (libc::SYS_linkat, "linkat"),
        (libc::SYS_mkdir, "mkdir"),
        (libc::SYS_mkdirat, "mkdirat"),
        (libc::SYS_mount, "mount"),
        (libc::SYS_open, "open"),
        (libc::SYS_openat, "openat"),
        (libc::SYS_openat2, "openat2"),
        (libc::SYS_stat, "stat"),
        (libc::SYS_lstat, "lstat"),
        (libc::SYS_newfstatat, "newfstatat"),
        (libc::SYS_statx, "statx"),
        (libc::SYS_perf_event_open, "perf_event_open"),
        (libc::SYS_process_vm_readv, "process_vm_readv"),
        (libc::SYS_ptrace, "ptrace"),
        (libc::SYS_rename, "rename"),
        (libc::SYS_renameat, "renameat"),
        (libc::SYS_renameat2, "renameat2"),
        (libc::SYS_rmdir, "rmdir"),
        (libc::SYS_setns, "setns"),
        (libc::SYS_socket, "socket"),
        (libc::SYS_symlink, "symlink"),
        (libc::SYS_symlinkat, "symlinkat"),
        (libc::SYS_truncate, "truncate"),
        (libc::SYS_unlink, "unlink"),
        (libc::SYS_unlinkat, "unlinkat"),
        (libc::SYS_unshare, "unshare"),
    ];
    known
        .iter()
        .find(|(number, _)| *number == call)
        .map_or_else(|| call.to_string(), |(_, name)| (*name).to_owned())
}
