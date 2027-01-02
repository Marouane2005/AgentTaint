//! What the helper program does before the sandboxed program starts.

use crate::filesystem::{build_root, restrict_access};
use crate::probe;
use crate::proxy::{INNER_THREADS, listen_inside, relay_inside};
use crate::seccomp::restrict_calls;
use agent_os_contracts::SandboxSpec;
use nix::sched::{CloneFlags, CpuSet, sched_getaffinity, sched_setaffinity, unshare};
use nix::sys::prctl::{set_dumpable, set_no_new_privs, set_pdeathsig};
use nix::sys::resource::{Resource, setrlimit};
use nix::sys::signal::Signal;
use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, recv, sendto, socket,
};
use nix::sys::stat::umask;
use nix::sys::wait::{WaitStatus, wait};
use nix::unistd::{Pid, close, getgid, getppid, getuid, setsid};
use rustix::thread::{
    CapabilitySet, CapabilitySets, clear_ambient_capability_set,
    configure_capability_in_ambient_set, remove_capability_from_bounding_set, set_capabilities,
};
use serde::{Deserialize, Serialize};
use std::fmt::Display;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::{AsRawFd, RawFd};
use std::path::PathBuf;
use std::process::{Command, ExitCode};

/// First argument with which the helper program is started.
pub const STAGE_ARGUMENT: &str = "stage";
/// Carries the job. Environments are only readable by the same user, command
/// lines by everyone.
pub(crate) const JOB_VARIABLE: &str = "AGENTTAINT_SANDBOX_JOB";

const SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const PROXY_VARIABLES: &[&str] = &["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"];
const MAX_OPEN_FILES: u64 = 1024;
const MAX_FILE_BYTES: u64 = 1 << 30;
/// Stage 1 and stage 2 count against the process limit too.
const OWN_PROCESSES: u64 = 2;

/// `Err` says which step failed and why.
pub(crate) type Step<T> = Result<T, String>;

pub(crate) fn step<T>(what: &str, result: Result<T, impl Display>) -> Step<T> {
    result.map_err(|e| format!("{what}: {e}"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Mode {
    /// Set everything up, then stop.
    Check,
    Run,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Job {
    pub spec: SandboxSpec,
    pub mode: Mode,
    /// Pipe to the launcher.
    pub report: RawFd,
    pub launcher: u32,
    pub proxy_socket: Option<PathBuf>,
}

/// Entry point of the helper program. `arguments` are the ones after
/// [`STAGE_ARGUMENT`].
pub fn stage_main(arguments: &[String]) -> ExitCode {
    let job = || -> Step<Job> {
        let text = step("read the job", std::env::var(JOB_VARIABLE))?;
        step("read the job", serde_json::from_str(&text))
    };
    // The caller's may keep the program out of its own root.
    umask(nix::sys::stat::Mode::from_bits_truncate(0o022));
    let result = match arguments {
        [stage] if stage == "1" => job().and_then(|job| {
            let mut report = open_report(&job)?;
            let result = first(&job);
            if let Err(reason) = &result {
                say(&mut report, "unenforceable", reason);
            }
            result
        }),
        [stage] if stage == "2" => job().and_then(|job| second(&job)),
        [stage, feature] if stage == "probe" => {
            probe::try_feature(feature).inspect_err(|reason| println!("{reason}"))
        }
        _ => Err("not meant to be started by hand".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("agenttaint-sandbox: {reason}");
            ExitCode::FAILURE
        }
    }
}

/// A new handle on the pipe, which started programs do not inherit.
fn open_report(job: &Job) -> Step<File> {
    let path = format!("/proc/self/fd/{}", job.report);
    step("open the report", OpenOptions::new().write(true).open(path))
}

fn say(report: &mut File, key: &str, text: &str) {
    // Without a report the launcher assumes the worst.
    let _ = writeln!(report, "{key} {}", text.replace('\n', " "));
}

/// Creates a user namespace and, inside it, the namespaces in `others`.
pub(crate) fn enter_namespaces(others: CloneFlags) -> Step<()> {
    let (uid, gid) = (getuid(), getgid());
    step("create namespaces", unshare(CloneFlags::CLONE_NEWUSER | others))?;
    // The same ids as outside, and no others.
    step("map users", fs::write("/proc/self/setgroups", "deny"))?;
    step("map users", fs::write("/proc/self/uid_map", format!("{uid} {uid} 1")))?;
    step("map groups", fs::write("/proc/self/gid_map", format!("{gid} {gid} 1")))
}

/// Stage 1, still in the host's pid namespace.
fn first(job: &Job) -> Step<()> {
    // The launcher kills this group, and dies together with it.
    step("start a session", setsid())?;
    step("follow the launcher", set_pdeathsig(Signal::SIGKILL))?;
    if u32::try_from(getppid().as_raw()) != Ok(job.launcher) {
        return Err("follow the launcher: it is gone".into());
    }
    enter_namespaces(
        CloneFlags::CLONE_NEWNS
            | CloneFlags::CLONE_NEWPID
            | CloneFlags::CLONE_NEWNET
            | CloneFlags::CLONE_NEWIPC
            | CloneFlags::CLONE_NEWUTS
            | CloneFlags::CLONE_NEWCGROUP,
    )?;
    pass_on_capabilities()?;
    let helper = step("find the helper program", std::env::current_exe())?;
    let mut child = step(
        "start process 1 of the sandbox",
        Command::new(helper).args([STAGE_ARGUMENT, "2"]).spawn(),
    )?;
    step("wait for the sandbox", child.wait()).map(drop)
}

/// Starting a program drops the capabilities of the new user namespace. Stage
/// 2 needs these three for its setup and gives them up at the end of it.
fn pass_on_capabilities() -> Step<()> {
    // Mounts and host name; loopback interface; bounding set.
    let needed = [CapabilitySet::SYS_ADMIN, CapabilitySet::NET_ADMIN, CapabilitySet::SETPCAP];
    let set = needed.iter().fold(CapabilitySet::empty(), |all, one| all | *one);
    let sets = CapabilitySets { effective: set, permitted: set, inheritable: set };
    step("limit capabilities", set_capabilities(None, sets))?;
    needed.iter().try_for_each(|capability| {
        step("pass on capabilities", configure_capability_in_ambient_set(*capability, true))
    })
}

/// Stage 2, process 1 of the new pid namespace.
fn second(job: &Job) -> Step<()> {
    let mut report = open_report(job)?;
    close_inherited(report.as_raw_fd())?;
    if let Err(reason) = confine(job) {
        say(&mut report, "unenforceable", &reason);
        return Ok(());
    }
    say(&mut report, "ready", "");
    if job.mode == Mode::Check {
        return Ok(());
    }
    let spec = &job.spec;
    let Some((program, arguments)) = spec.command.split_first() else {
        say(&mut report, "failed", "command is empty");
        return Ok(());
    };
    let child = Command::new(program)
        .args(arguments)
        .env_clear()
        .envs(environment(spec))
        .current_dir(&spec.working_dir)
        .spawn();
    let child = match child {
        Ok(child) => Pid::from_raw(child.id() as i32),
        Err(error) => {
            say(&mut report, "failed", &format!("cannot start {program}: {error}"));
            return Ok(());
        }
    };
    // Orphans end up here as well and must be reaped. When this process
    // returns, the kernel kills whatever is left.
    loop {
        match step("wait for the program", wait())? {
            WaitStatus::Exited(pid, code) if pid == child => {
                say(&mut report, "exit", &code.to_string());
                return Ok(());
            }
            WaitStatus::Signaled(pid, signal, _) if pid == child => {
                say(&mut report, "signal", signal.as_str());
                return Ok(());
            }
            _ => {}
        }
    }
}

/// Descriptors the launcher forgot about could lead out of the sandbox.
fn close_inherited(keep: RawFd) -> Step<()> {
    let open: Vec<RawFd> = step("list open files", fs::read_dir("/proc/self/fd"))?
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .filter(|fd| *fd > 2 && *fd != keep)
        .collect();
    for fd in open {
        // One of them was the directory listing, which is closed already.
        let _ = close(fd);
    }
    Ok(())
}

/// Gives up everything the spec does not grant. The order matters: each step
/// needs a privilege that a later one takes away.
fn confine(job: &Job) -> Step<()> {
    let spec = &job.spec;
    step("follow stage 1", set_pdeathsig(Signal::SIGKILL))?;
    step("set the host name", nix::unistd::sethostname("sandbox"))?;
    let proxy_port = spec.proxy_address()?.map(|address| address.port());
    let listener = match proxy_port {
        Some(port) => {
            raise_loopback()?;
            Some(step("listen in place of the proxy", listen_inside(port))?)
        }
        None => None,
    };
    build_root(spec, job.proxy_socket.as_deref())?;
    limit_resources(spec)?;
    // Keeps the sandboxed program, which runs as the same user, out of this
    // process.
    step("hide process 1", set_dumpable(false))?;
    step("forbid new privileges", set_no_new_privs())?;
    drop_capabilities()?;
    restrict_access(spec, proxy_port)?;
    restrict_calls(proxy_port.is_some())?;
    // Started last, so that the relay is confined as well.
    listener.map_or(Ok(()), |l| step("relay to the proxy", relay_inside(l)))?;
    // The program itself is not looked for here: that it is missing says
    // nothing about the host.
    step(
        &format!("enter the working directory {}", spec.working_dir.display()),
        fs::read_dir(&spec.working_dir),
    )
    .map(drop)
}

fn limit_resources(spec: &SandboxSpec) -> Step<()> {
    let limits = &spec.limits;
    let wanted = spec.whole_processors().map_err(|e| e.to_string())?;
    let myself = Pid::from_raw(0);
    let available = step("read the processors", sched_getaffinity(myself))?;
    let mut chosen = CpuSet::new();
    (0..CpuSet::count())
        .filter(|cpu| available.is_set(*cpu).unwrap_or(false))
        .take(wanted)
        .try_for_each(|cpu| step("choose processors", chosen.set(cpu)))?;
    step("limit the processors", sched_setaffinity(myself, &chosen))?;

    let relay = if spec.proxy_address()?.is_some() { u64::from(INNER_THREADS) } else { 0 };
    // Backs up the wall clock for a program that never sleeps.
    let cpu_seconds = (limits.wall_clock_ms.div_ceil(1000) + 1).saturating_mul(wanted as u64);
    for (resource, value) in [
        (Resource::RLIMIT_AS, limits.memory_bytes),
        (Resource::RLIMIT_CORE, 0),
        (Resource::RLIMIT_CPU, cpu_seconds),
        (Resource::RLIMIT_FSIZE, MAX_FILE_BYTES),
        (Resource::RLIMIT_MEMLOCK, 64 << 10),
        (Resource::RLIMIT_NOFILE, MAX_OPEN_FILES),
        (Resource::RLIMIT_NPROC, u64::from(limits.max_processes) + OWN_PROCESSES + relay),
    ] {
        // A lower limit that already applies stays.
        let (_, hard) = step("read a limit", nix::sys::resource::getrlimit(resource))?;
        let value = value.min(hard);
        step(&format!("set {resource:?}"), setrlimit(resource, value, value))?;
    }
    Ok(())
}

fn drop_capabilities() -> Step<()> {
    step("clear ambient capabilities", clear_ambient_capability_set())?;
    for bit in 0..64 {
        let capability = CapabilitySet::from_bits_retain(1 << bit);
        match remove_capability_from_bounding_set(capability) {
            // The first one this kernel does not know.
            Err(rustix::io::Errno::INVAL) if bit > 0 => break,
            result => step("drop a capability", result)?,
        }
    }
    let none = CapabilitySets {
        effective: CapabilitySet::empty(),
        permitted: CapabilitySet::empty(),
        inheritable: CapabilitySet::empty(),
    };
    step("drop all capabilities", set_capabilities(None, none))
}

/// Brings up `lo` in the new network namespace, which takes a netlink message.
fn raise_loopback() -> Step<()> {
    let run = || -> nix::Result<i32> {
        let netlink = socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::SOCK_CLOEXEC,
            SockProtocol::NetlinkRoute,
        )?;
        let up = (libc::IFF_UP as u32).to_ne_bytes();
        let flags = (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16;
        let mut message = Vec::new();
        // struct nlmsghdr: length, type, flags, sequence, port
        message.extend(32u32.to_ne_bytes());
        message.extend(libc::RTM_NEWLINK.to_ne_bytes());
        message.extend(flags.to_ne_bytes());
        message.extend([0; 8]);
        // struct ifinfomsg: family, padding, type, index (lo is 1), flags, mask
        message.extend([0; 4]);
        message.extend(1i32.to_ne_bytes());
        message.extend(up);
        message.extend(up);
        let fd = netlink.as_raw_fd();
        sendto(fd, &message, &NetlinkAddr::new(0, 0), MsgFlags::empty())?;
        let mut answer = [0u8; 256];
        recv(fd, &mut answer, MsgFlags::empty())?;
        // struct nlmsgerr follows the header and starts with a negative errno.
        let [.., a, b, c, d] = answer.first_chunk::<20>().copied().unwrap_or([0xff; 20]);
        Ok(i32::from_ne_bytes([a, b, c, d]))
    };
    match step("raise the loopback interface", run())? {
        0 => Ok(()),
        error => Err(format!(
            "raise the loopback interface: {}",
            nix::errno::Errno::from_raw(error.wrapping_neg())
        )),
    }
}

/// Exactly what the spec lists plus a safe `PATH`, without the variables that
/// make a loader or shell run other code.
fn environment(spec: &SandboxSpec) -> Vec<(String, String)> {
    let mut variables = vec![("PATH".to_owned(), SAFE_PATH.to_owned())];
    if let Ok(Some(address)) = spec.proxy_address() {
        // Inside, the proxy is always on the loopback interface.
        let url = format!("http://127.0.0.1:{}", address.port());
        variables.extend(PROXY_VARIABLES.iter().map(|name| (name.to_string(), url.clone())));
    }
    variables.extend(spec.environment.iter().filter(|(name, _)| !loads_code(name)).cloned());
    variables
}

fn loads_code(name: &str) -> bool {
    name.starts_with("LD_")
        || ["BASH_ENV", "ENV", "GCONV_PATH", "GLIBC_TUNABLES", "LOCPATH", "SHELLOPTS"]
            .contains(&name)
}

#[cfg(test)]
mod tests {
    //! These need no namespaces, so they run on every host.

    use super::*;
    use agent_os_contracts::{ContractVersion, NetworkPolicy, ResourceLimits};
    use std::net::TcpListener;

    fn spec(granted: PathBuf) -> SandboxSpec {
        SandboxSpec {
            contract_version: ContractVersion::CURRENT,
            agent_id: "a".into(),
            session_id: "s".into(),
            command: vec!["true".into()],
            working_dir: "/".into(),
            environment: vec![],
            read_only_paths: vec![granted],
            writable_paths: vec![],
            network: NetworkPolicy::DenyAll,
            limits: ResourceLimits {
                memory_bytes: 256 << 20,
                max_processes: 8,
                cpu_millis_per_second: 1000,
                wall_clock_ms: 1000,
            },
        }
    }

    #[test]
    fn landlock_and_seccomp_hold_without_namespaces() {
        // Not in `/tmp`, which every sandbox may write to.
        let dir = tempfile::tempdir_in("/var/tmp").unwrap();
        fs::create_dir(dir.path().join("granted")).unwrap();
        fs::write(dir.path().join("granted/file"), "x").unwrap();
        fs::write(dir.path().join("hidden"), "x").unwrap();
        // Both apply to one thread, which ends with the test.
        let confined = std::thread::spawn(move || {
            restrict_access(&spec(dir.path().join("granted")), None).unwrap();
            restrict_calls(false).unwrap();
            assert!(fs::read(dir.path().join("granted/file")).is_ok());
            assert!(fs::read(dir.path().join("hidden")).is_err());
            assert!(fs::write(dir.path().join("granted/file"), "y").is_err());
            assert!(TcpListener::bind("127.0.0.1:0").is_err());
            assert!(unshare(CloneFlags::CLONE_NEWUSER).is_err());
            assert!(nix::sys::ptrace::traceme().is_err());
        });
        confined.join().unwrap();
    }

    #[test]
    fn resource_limits_hold_without_namespaces() {
        // Limits cover the whole process, so another one takes them on.
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "stage::tests::inside_limits"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
    }

    #[test]
    #[ignore = "runs in a process of its own"]
    fn inside_limits() {
        limit_resources(&spec("/usr".into())).unwrap();
        assert!(Vec::<u8>::new().try_reserve_exact(512 << 20).is_err());
        assert_eq!(std::thread::available_parallelism().unwrap().get(), 1);
        for resource in [Resource::RLIMIT_CORE, Resource::RLIMIT_NOFILE] {
            assert!(setrlimit(resource, 1 << 20, 1 << 20).is_err(), "{resource:?} was raised");
        }
    }

    #[test]
    fn loader_variables_are_stripped() {
        let mut spec = spec("/usr".into());
        spec.environment = ["LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "GCONV_PATH", "KEPT"]
            .map(|name| (name.to_owned(), "x".to_owned()))
            .into();
        let names: Vec<_> = environment(&spec).into_iter().map(|(name, _)| name).collect();
        assert_eq!(names, ["PATH", "KEPT"]);
    }
}
