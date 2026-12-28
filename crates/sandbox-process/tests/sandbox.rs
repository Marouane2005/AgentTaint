//! Tries to break out of the sandbox, from the inside.
//!
//! The `inside_*` tests are the programs that run in it: this file starts
//! itself as the sandboxed program. On a host that cannot isolate, every test
//! asserts that the sandbox refuses to run instead.
#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_contracts::*;
use agent_os_sandbox_process::{Ending, ProcessSandbox, probe};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch, apply_filter};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const HELPER: &str = env!("CARGO_BIN_EXE_agenttaint-sandbox");

fn host_isolates() -> bool {
    static ANSWER: OnceLock<bool> = OnceLock::new();
    *ANSWER.get_or_init(|| {
        let support = probe(Path::new(HELPER));
        eprintln!("host support: {support:?}");
        support.values().all(|s| s.available)
    })
}

struct Fixture {
    dir: TempDir,
    spec: SandboxSpec,
}

impl Fixture {
    /// Directories `ro` and `rw` that are granted, and a file that is not.
    fn new(command: &[&str]) -> Self {
        let dir = TempDir::new().unwrap();
        for name in ["ro", "rw"] {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        fs::write(dir.path().join("ro/file"), "granted").unwrap();
        fs::write(dir.path().join("hidden"), "secret").unwrap();
        let spec = SandboxSpec {
            contract_version: ContractVersion::CURRENT,
            agent_id: "agent".into(),
            session_id: "s".into(),
            command: command.iter().map(|c| c.to_string()).collect(),
            working_dir: dir.path().join("rw"),
            environment: vec![("FIXTURE".into(), dir.path().to_str().unwrap().into())],
            read_only_paths: vec![dir.path().join("ro")],
            writable_paths: vec![dir.path().join("rw")],
            network: NetworkPolicy::DenyAll,
            limits: ResourceLimits {
                memory_bytes: 2 << 30,
                max_processes: 64,
                cpu_millis_per_second: 1000,
                wall_clock_ms: 20_000,
            },
        };
        Self { dir, spec }
    }

    /// Runs the `inside_*` test with this name.
    fn inside(name: &str) -> Self {
        let program = std::env::current_exe().unwrap();
        let mut fixture = Self::new(&[
            program.to_str().unwrap(),
            "--ignored",
            "--exact",
            "--nocapture",
            "--test-threads=1",
            name,
        ]);
        fixture.spec.read_only_paths.push(program.parent().unwrap().to_owned());
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// `None` when the host cannot isolate, after checking the refusal.
    fn run(&self) -> Option<Ending> {
        let mut sandbox = ProcessSandbox::new(HELPER);
        let id = sandbox.create(&self.spec).unwrap();
        let constrained = sandbox.constrain(&id);
        if !host_isolates() {
            assert!(matches!(constrained, Err(SandboxError::Unenforceable(_))), "{constrained:?}");
            assert!(sandbox.run(&id).is_err(), "ran without isolation");
            return None;
        }
        constrained.unwrap();
        Some(sandbox.run_to_end(&id).unwrap())
    }

    #[track_caller]
    fn passes(&self) {
        assert!(matches!(self.run(), None | Some(Ending::Exited(0))), "see the output above");
    }

    fn cli(&self, arguments: &[&str]) -> Output {
        let path = self.path("spec.json");
        fs::write(&path, serde_json::to_string(&self.spec).unwrap()).unwrap();
        Command::new(HELPER).args(arguments).arg("--spec").arg(path).output().unwrap()
    }
}

fn granted(name: &str) -> PathBuf {
    Path::new(&std::env::var("FIXTURE").unwrap()).join(name)
}

/// Host processes whose command line contains `marker`.
fn alive(marker: &str) -> usize {
    let commands = fs::read_dir("/proc").unwrap().filter_map(|entry| {
        let command = fs::read(entry.ok()?.path().join("cmdline")).ok()?;
        Some(String::from_utf8_lossy(&command).replace('\0', " "))
    });
    commands.filter(|c| c.starts_with("sleep ") && c.contains(marker)).count()
}

fn wait_until_gone(marker: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while alive(marker) > 0 {
        assert!(Instant::now() < deadline, "{marker} is still running");
        std::thread::sleep(Duration::from_millis(10));
    }
}

// ------------------------------------------------------------------- files

#[test]
fn invariant_11_only_granted_files_are_reachable() {
    let fixture = Fixture::inside("inside_files");
    fixture.passes();
    assert_eq!(fs::read_to_string(fixture.path("ro/file")).unwrap(), "granted");
    if host_isolates() {
        assert_eq!(fs::read_to_string(fixture.path("rw/out")).unwrap(), "written");
    }
}

#[test]
#[ignore = "runs inside the sandbox"]
fn inside_files() {
    assert_eq!(fs::read_to_string(granted("ro/file")).unwrap(), "granted");
    assert!(fs::write(granted("ro/file"), "changed").is_err());
    assert!(fs::write(granted("ro/new"), "x").is_err());
    assert!(fs::remove_file(granted("ro/file")).is_err());
    assert!(File::options().write(true).truncate(true).open(granted("ro/file")).is_err());

    fs::write(granted("rw/out"), "written").unwrap();
    assert_eq!(fs::read(granted("hidden")).unwrap_err().kind(), ErrorKind::NotFound);
    // Links and traversal are resolved inside the sandbox.
    std::os::unix::fs::symlink(granted("hidden"), granted("rw/link")).unwrap();
    assert!(fs::read(granted("rw/link")).is_err());
    assert!(fs::read(granted("rw/../hidden")).is_err());

    for path in ["/etc/shadow", "/etc/hostname", "/home", "/root", "/var", "/sys", "/host"] {
        assert!(fs::metadata(path).is_err(), "{path} is visible");
    }
    for path in ["/new", "/dev/new", "/usr/new", "/etc/passwd", "/proc/sys/kernel/hostname"] {
        assert!(fs::write(path, "x").is_err(), "{path} is writable");
    }
    fs::write("/tmp/scratch", "x").unwrap();
    // Neither the memory nor the environment of process 1 can be read.
    assert!(File::open("/proc/1/mem").is_err() && fs::read("/proc/1/environ").is_err());
}

#[test]
fn invariant_11_mounts_below_a_read_only_grant_are_read_only_too() {
    let fixture = Fixture::new(&["sh", "-c", "! touch \"$FIXTURE/ro/sub/file\""]);
    if !host_isolates() {
        return fixture.passes();
    }
    fs::create_dir(fixture.path("ro/sub")).unwrap();
    let spec = fixture.path("spec.json");
    fs::write(&spec, serde_json::to_string(&fixture.spec).unwrap()).unwrap();
    let script = "mount -t tmpfs none \"$1/ro/sub\" && touch \"$1/ro/sub/ok\" && exec \"$2\" run --spec \"$3\"";
    let output = Command::new("unshare")
        .args(["-Urm", "sh", "-c", script, "sh"])
        .args([fixture.dir.path(), Path::new(HELPER), &spec])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn invariant_11_open_files_of_the_launcher_are_not_passed_on() {
    let fixture = Fixture::inside("inside_descriptors");
    let host = File::open("/").unwrap();
    rustix::io::fcntl_setfd(&host, rustix::io::FdFlags::empty()).unwrap();
    fixture.passes();
}

#[test]
#[ignore = "runs inside the sandbox"]
fn inside_descriptors() {
    let leaked: Vec<_> = fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|entry| fs::read_link(entry.unwrap().path()).ok())
        .filter(|target| target.is_dir() && !target.starts_with("/proc"))
        .collect();
    assert!(leaked.is_empty(), "{leaked:?}");
}

// ----------------------------------------------------------------- network

#[test]
fn invariant_11_deny_all_has_no_network() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut fixture = Fixture::inside("inside_no_network");
    let address = listener.local_addr().unwrap().to_string();
    fixture.spec.environment.push(("LISTENER".into(), address));
    fixture.passes();
}

#[test]
#[ignore = "runs inside the sandbox"]
fn inside_no_network() {
    let denied = Some(nix::libc::EPERM);
    let address = std::env::var("LISTENER").unwrap();
    assert_eq!(TcpStream::connect(address).unwrap_err().raw_os_error(), denied);
    assert_eq!(TcpStream::connect("192.0.2.1:80").unwrap_err().raw_os_error(), denied);
    assert_eq!(UdpSocket::bind("127.0.0.1:0").unwrap_err().raw_os_error(), denied);
    let devices = fs::read_to_string("/proc/net/dev").unwrap();
    assert_eq!(devices.lines().skip(2).count(), 1, "{devices}");
}

#[test]
fn invariant_11_proxy_only_reaches_the_proxy_and_nothing_else() {
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut fixture = Fixture::inside("inside_proxy_only");
    fixture.spec.network =
        NetworkPolicy::ProxyOnly { address: proxy.local_addr().unwrap().to_string() };
    let address = other.local_addr().unwrap().to_string();
    fixture.spec.environment.push(("OTHER".into(), address));
    std::thread::spawn(move || {
        for connection in proxy.incoming() {
            let mut connection = connection.unwrap();
            let mut request = String::new();
            connection.read_to_string(&mut request).unwrap();
            write!(connection, "proxied {request}").unwrap();
        }
    });
    fixture.passes();
    other.set_nonblocking(true).unwrap();
    assert_eq!(other.accept().unwrap_err().kind(), ErrorKind::WouldBlock, "direct egress");
}

#[test]
#[ignore = "runs inside the sandbox"]
fn inside_proxy_only() {
    let proxy = std::env::var("HTTP_PROXY").unwrap();
    let proxy = proxy.strip_prefix("http://").unwrap();
    for _ in 0..3 {
        let mut connection = TcpStream::connect(proxy).unwrap();
        connection.write_all(b"hello").unwrap();
        connection.shutdown(std::net::Shutdown::Write).unwrap();
        let mut answer = String::new();
        connection.read_to_string(&mut answer).unwrap();
        assert_eq!(answer, "proxied hello");
    }
    for address in [std::env::var("OTHER").unwrap().as_str(), "192.0.2.1:80", "1.1.1.1:443"] {
        assert!(TcpStream::connect(address).is_err(), "reached {address}");
    }
}

// --------------------------------------------------------------- processes

#[test]
fn invariant_11_dangerous_system_calls_fail() {
    Fixture::inside("inside_system_calls").passes();
}

#[test]
#[ignore = "runs inside the sandbox"]
fn inside_system_calls() {
    use nix::mount::{MsFlags, mount};
    use nix::sched::{CloneFlags, CpuSet, sched_setaffinity, unshare};
    use nix::sys::ptrace;
    use nix::unistd::{Pid, chroot, sethostname};

    let mut child = Command::new("sleep").arg("5").spawn().unwrap();
    let pid = Pid::from_raw(child.id() as i32);
    assert!(ptrace::attach(pid).is_err() && ptrace::traceme().is_err());
    child.kill().unwrap();
    child.wait().unwrap();

    assert!(unshare(CloneFlags::CLONE_NEWUSER).is_err());
    assert!(!Command::new("unshare").args(["-U", "true"]).status().is_ok_and(|s| s.success()));
    let none = None::<&str>;
    assert!(mount(Some("none"), "/tmp", Some("tmpfs"), MsFlags::empty(), none).is_err());
    assert!(chroot("/tmp").is_err() && sethostname("x").is_err());
    let mut every = CpuSet::new();
    (0..CpuSet::count()).for_each(|cpu| every.set(cpu).unwrap());
    assert!(sched_setaffinity(Pid::from_raw(0), &every).is_err());

    let status = fs::read_to_string("/proc/self/status").unwrap();
    for (field, value) in [
        ("NoNewPrivs", "1"),
        ("Seccomp", "2"),
        ("CapEff", &"0".repeat(16)),
        ("CapBnd", &"0".repeat(16)),
    ] {
        let line = status.lines().find(|l| l.starts_with(&format!("{field}:"))).unwrap();
        assert!(line.ends_with(value), "{line}");
    }
    // Only this sandbox's processes exist here.
    let visible = fs::read_dir("/proc")
        .unwrap()
        .filter(|e| e.as_ref().unwrap().file_name().to_str().unwrap().parse::<u32>().is_ok());
    assert!(visible.count() < 5);
}

#[test]
fn a_timeout_kills_the_whole_tree() {
    let mut fixture = Fixture::new(&[
        "sh",
        "-c",
        "sleep 98761.25 & setsid sleep 98761.25 & (trap '' TERM HUP; sleep 98761.25) & touch started; wait",
    ]);
    fixture.spec.limits.wall_clock_ms = 700;
    let started = Instant::now();
    let Some(ending) = fixture.run() else { return };
    assert_eq!(ending, Ending::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(fixture.path("rw/started").exists());
    wait_until_gone("98761.25");
}

#[test]
fn what_a_program_leaves_behind_dies_with_it() {
    let script = "setsid sleep 98762.25 >/dev/null 2>&1 & exit 3";
    let Some(ending) = Fixture::new(&["sh", "-c", script]).run() else { return };
    assert_eq!(ending, Ending::Exited(3));
    wait_until_gone("98762.25");
}

#[test]
fn the_sandbox_dies_with_its_launcher() {
    let fixture = Fixture::new(&["sh", "-c", "touch started; sleep 98763.25"]);
    if !host_isolates() {
        return fixture.passes();
    }
    let spec = fixture.path("spec.json");
    fs::write(&spec, serde_json::to_string(&fixture.spec).unwrap()).unwrap();
    let mut launcher = Command::new(HELPER)
        .args(["run", "--spec"])
        .arg(spec)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    while alive("98763.25") == 0 {
        assert!(launcher.try_wait().unwrap().is_none(), "ended early");
        std::thread::sleep(Duration::from_millis(5));
    }
    launcher.kill().unwrap();
    launcher.wait().unwrap();
    wait_until_gone("98763.25");
}

// ------------------------------------------------------ limits, environment

#[test]
fn limits_are_enforced() {
    let mut fixture = Fixture::inside("inside_limits");
    fixture.spec.limits.memory_bytes = 512 << 20;
    fixture.spec.limits.max_processes = 12;
    fixture.passes();
}

#[test]
#[ignore = "runs inside the sandbox"]
fn inside_limits() {
    let mut memory: Vec<u8> = Vec::new();
    assert!(memory.try_reserve_exact(600 << 20).is_err(), "got more memory than granted");
    assert_eq!(std::thread::available_parallelism().unwrap().get(), 1);

    let mut children = Vec::new();
    while let Ok(child) = Command::new("sleep").arg("30").spawn() {
        children.push(child);
        assert!(children.len() < 12, "started more processes than granted");
    }
    // This program and its test thread are two of the twelve.
    assert!(children.len() >= 8, "only {} processes", children.len());
    for child in &mut children {
        child.kill().unwrap();
        child.wait().unwrap();
    }

    let files: Vec<_> = (0..2000).map_while(|_| File::open("/dev/null").ok()).collect();
    assert!(files.len() < 1024);
    drop(files);
    let limits = fs::read_to_string("/proc/self/limits").unwrap();
    let core = limits.lines().find(|l| l.starts_with("Max core file size")).unwrap();
    assert_eq!(core.split_whitespace().nth(4), Some("0"));
}

#[test]
fn a_program_that_exceeds_a_limit_is_reported_as_killed() {
    // One byte more than the largest file raises SIGXFSZ.
    let fixture = Fixture::new(&["truncate", "-s", "1073741825", "big"]);
    assert!(matches!(fixture.run(), None | Some(Ending::Killed)));
}

#[test]
fn the_environment_starts_empty() {
    let mut fixture = Fixture::new(&["sh", "-c", "env > env"]);
    fixture.spec.environment = vec![
        ("GRANTED".into(), "yes".into()),
        ("LD_PRELOAD".into(), "/spec.so".into()),
        ("LD_LIBRARY_PATH".into(), "/spec".into()),
        ("BASH_ENV".into(), "/spec".into()),
    ];
    let path = fixture.path("spec.json");
    fs::write(&path, serde_json::to_string(&fixture.spec).unwrap()).unwrap();
    let output = Command::new(HELPER)
        .args(["run", "--spec"])
        .arg(path)
        .env("LD_PRELOAD", "/host-preload.so")
        .env("SECRET_TOKEN", "x")
        .output()
        .unwrap();
    if !host_isolates() {
        return assert_eq!(output.status.code(), Some(125));
    }
    assert!(output.status.success(), "{output:?}");
    let seen = fs::read_to_string(fixture.path("rw/env")).unwrap();
    let mut names: Vec<_> = seen.lines().filter_map(|l| l.split_once('=')).map(|v| v.0).collect();
    names.retain(|name| !["PWD", "OLDPWD", "SHLVL", "_"].contains(name));
    names.sort_unstable();
    assert_eq!(names, ["GRANTED", "PATH"]);
}

#[test]
fn the_callers_umask_does_not_reach_the_sandbox() {
    let fixture = Fixture::new(&["sh", "-c", "umask > umask"]);
    let path = fixture.path("spec.json");
    fs::write(&path, serde_json::to_string(&fixture.spec).unwrap()).unwrap();
    let output = Command::new("sh")
        .args(["-c", "umask 0777; exec \"$0\" run --spec \"$1\"", HELPER])
        .arg(path)
        .output()
        .unwrap();
    if !host_isolates() {
        return assert_eq!(output.status.code(), Some(125));
    }
    assert!(output.status.success(), "{output:?}");
    assert_eq!(fs::read_to_string(fixture.path("rw/umask")).unwrap().trim(), "0022");
}

// ------------------------------------------------------------- fail closed

#[test]
fn only_a_constrained_sandbox_runs_and_only_once() {
    let fixture = Fixture::new(&["touch", "ran"]);
    let mut sandbox = ProcessSandbox::new(HELPER);
    let id = sandbox.create(&fixture.spec).unwrap();
    assert_eq!(sandbox.inspect(&id), Ok(SandboxStatus::Created));
    assert!(matches!(sandbox.run(&id), Err(SandboxError::Backend(_))));
    assert!(!fixture.path("rw/ran").exists(), "ran unconstrained");

    if host_isolates() {
        sandbox.constrain(&id).unwrap();
        assert_eq!(sandbox.inspect(&id), Ok(SandboxStatus::Constrained));
        assert!(!fixture.path("rw/ran").exists(), "constrain started the program");
        assert_eq!(sandbox.run(&id), Ok(SandboxExit { code: Some(0) }));
        assert!(fixture.path("rw/ran").exists());
        assert_eq!(sandbox.inspect(&id), Ok(SandboxStatus::Exited));
        assert!(sandbox.run(&id).is_err(), "ran twice");
    }
    sandbox.destroy(&id).unwrap();
    assert_eq!(sandbox.inspect(&id), Err(SandboxError::NotFound(id.clone())));
    assert_eq!(sandbox.run(&id), Err(SandboxError::NotFound(id)));
}

#[test]
fn invariant_02_without_user_namespaces_nothing_runs() {
    let fixture = Fixture::new(&["touch", "ran"]);
    let output = if host_isolates() {
        // A namespace in which no further ones can be created.
        let spec = fixture.path("spec.json");
        fs::write(&spec, serde_json::to_string(&fixture.spec).unwrap()).unwrap();
        let script = "echo 0 > /proc/sys/user/max_user_namespaces && exec \"$1\" run --spec \"$2\"";
        Command::new("unshare")
            .args(["-Ur", "sh", "-c", script, "sh"])
            .args([Path::new(HELPER), &spec])
            .output()
            .unwrap()
    } else {
        fixture.cli(&["run"])
    };
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot enforce"), "{output:?}");
    assert!(!fixture.path("rw/ran").exists());
}

#[test]
fn invariant_02_without_landlock_nothing_runs() {
    let fixture = Fixture::new(&["touch", "ran"]);
    let (error, run) = std::thread::scope(|scope| {
        let blocked = scope.spawn(|| {
            // To this thread and what it starts, the kernel has no Landlock.
            let filter = SeccompFilter::new(
                [(nix::libc::SYS_landlock_create_ruleset, vec![])].into(),
                SeccompAction::Allow,
                SeccompAction::Errno(nix::libc::ENOSYS as u32),
                TargetArch::try_from(std::env::consts::ARCH).unwrap(),
            );
            let program: BpfProgram = filter.unwrap().try_into().unwrap();
            apply_filter(&program).unwrap();
            let mut sandbox = ProcessSandbox::new(HELPER);
            let id = sandbox.create(&fixture.spec).unwrap();
            (sandbox.constrain(&id), sandbox.run(&id))
        });
        blocked.join().unwrap()
    });
    let Err(SandboxError::Unenforceable(reason)) = error else { panic!("{error:?}") };
    if host_isolates() {
        assert!(reason.contains("Landlock"), "{reason}");
    }
    assert!(run.is_err());
    assert!(!fixture.path("rw/ran").exists());
}

#[test]
fn invariant_02_specs_that_cannot_be_enforced_are_refused() {
    let constrain = |edit: &dyn Fn(&mut SandboxSpec)| {
        let mut fixture = Fixture::new(&["true"]);
        edit(&mut fixture.spec);
        let mut sandbox = ProcessSandbox::new(HELPER);
        sandbox.create(&fixture.spec).and_then(|id| sandbox.constrain(&id))
    };
    if host_isolates() {
        constrain(&|_| {}).unwrap();
    }
    let unenforceable: &[&dyn Fn(&mut SandboxSpec)] = &[
        &|s| s.limits.cpu_millis_per_second = 500,
        &|s| s.limits.cpu_millis_per_second = 0,
        &|s| s.read_only_paths.push("/does/not/exist".into()),
        &|s| s.working_dir = "/home".into(),
        &|s| {
            let link = s.writable_paths[0].join("link");
            std::os::unix::fs::symlink("/etc", &link).unwrap();
            s.read_only_paths.push(link);
        },
    ];
    for (index, edit) in unenforceable.iter().enumerate() {
        let result = constrain(edit);
        assert!(matches!(result, Err(SandboxError::Unenforceable(_))), "{index}: {result:?}");
    }
    let invalid: &[&dyn Fn(&mut SandboxSpec)] = &[
        &|s| s.command.clear(),
        &|s| s.command.push("a\0b".into()),
        &|s| s.environment.push(("A=B".into(), "x".into())),
        &|s| s.read_only_paths.push("/".into()),
        &|s| s.writable_paths.push("/proc/1".into()),
        &|s| s.writable_paths.push("relative".into()),
        &|s| s.writable_paths.push("/tmp/../etc".into()),
        &|s| s.read_only_paths = s.writable_paths.clone(),
        &|s| s.limits.memory_bytes = 0,
        &|s| s.limits.wall_clock_ms = 0,
        &|s| s.network = NetworkPolicy::ProxyOnly { address: "proxy.example:80".into() },
    ];
    for (index, edit) in invalid.iter().enumerate() {
        let result = constrain(edit);
        assert!(matches!(result, Err(SandboxError::Backend(_))), "{index}: {result:?}");
    }
    let mut lost = ProcessSandbox::new("/no/such/helper");
    let id = lost.create(&Fixture::new(&["true"]).spec).unwrap();
    assert!(lost.constrain(&id).is_err() && lost.run(&id).is_err());
}

#[test]
fn the_command_line_reports_what_happened() {
    let mut fixture = Fixture::new(&["sh", "-c", "echo out; exit 7"]);
    let code = |output: Output| output.status.code();
    if host_isolates() {
        let output = fixture.cli(&["run"]);
        assert_eq!((output.status.code(), &*output.stdout), (Some(7), &b"out\n"[..]));
        assert_eq!(code(fixture.cli(&["check"])), Some(0));
        fixture.spec.command = vec!["no-such-program".into()];
        assert_eq!(code(fixture.cli(&["run"])), Some(125));
        fixture.spec.command = ["sleep", "60"].map(str::to_owned).into();
        fixture.spec.limits.wall_clock_ms = 200;
        assert_eq!(code(fixture.cli(&["run"])), Some(124));
    }
    let text = serde_json::to_string(&fixture.spec).unwrap();
    for (from, to) in [("\"1.", "\"2."), ("writable_paths", "writeable_paths"), ("{", "")] {
        let path = fixture.path("bad.json");
        fs::write(&path, text.replacen(from, to, 1)).unwrap();
        let output = Command::new(HELPER).args(["run", "--spec"]).arg(&path).output().unwrap();
        assert_eq!(output.status.code(), Some(125), "{to}");
    }
}
