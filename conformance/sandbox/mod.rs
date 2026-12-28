//! What every sandbox tier has to hold, tried from the inside.
//!
//! Each backend includes this file in its tests and provides, one level up:
//!
//! - `fn sandbox(verb: &str, spec: &Path) -> Option<Command>`: its command line
//!   for `run` and `check`. `None` if this host cannot run the backend, after
//!   checking that it refuses to.
//! - `fn slower() -> u32`: how many times slower than usual this host is.
//!
//! The `inside_*` tests are the programs that run in the sandbox: the test
//! program starts itself there.

use agent_os_contracts::*;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// Exit codes that every sandbox program shares.
const TIMED_OUT: i32 = 124;
const NOT_RUN: i32 = 125;
const KILLED: i32 = 137;

pub struct Fixture {
    dir: TempDir,
    pub spec: SandboxSpec,
}

impl Fixture {
    /// Folders `ro` and `rw` that are granted, and files that are not. Not in
    /// `/tmp`, which every sandbox may use.
    pub fn new(command: &[&str]) -> Self {
        let dir = tempfile::tempdir_in("/var/tmp").unwrap();
        for name in ["ro", "rw"] {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        fs::write(dir.path().join("ro/file"), "granted").unwrap();
        fs::write(dir.path().join("rw/changed"), "before, and longer than after").unwrap();
        fs::write(dir.path().join("rw/removed"), "before").unwrap();
        fs::write(dir.path().join("hidden"), "secret").unwrap();
        // Starts with the name of a grant without being in it.
        fs::write(dir.path().join("ro-not"), "secret").unwrap();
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
                memory_bytes: 512 << 20,
                max_processes: 32,
                cpu_millis_per_second: 1000,
                wall_clock_ms: 20_000 * u64::from(super::slower()),
            },
        };
        Self { dir, spec }
    }

    /// Runs the `inside_*` test with this full name.
    pub fn inside(name: &str) -> Self {
        let mut fixture = Self::new(&[]);
        let folder = fixture.path("program");
        fs::create_dir(&folder).unwrap();
        // Alone, because some backends copy what they grant.
        let program = folder.join("test");
        fs::copy(std::env::current_exe().unwrap(), &program).unwrap();
        let words = ["--ignored", "--exact", "--nocapture", "--test-threads=1", name];
        fixture.spec.command = vec![program.to_str().unwrap().into()];
        fixture.spec.command.extend(words.map(str::to_owned));
        fixture.spec.read_only_paths.push(folder);
        fixture
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn command(&self, verb: &str) -> Option<Command> {
        let path = self.path("spec.json");
        fs::write(&path, serde_json::to_string(&self.spec).unwrap()).unwrap();
        super::sandbox(verb, &path)
    }

    /// `None` when the host cannot run this backend.
    pub fn run(&self) -> Option<Output> {
        let output = self.command("run")?.stdin(Stdio::null()).output().unwrap();
        eprintln!("{}", String::from_utf8_lossy(&output.stdout));
        eprintln!("{}", String::from_utf8_lossy(&output.stderr));
        Some(output)
    }

    /// Whether it ran at all. For [`Self::inside`].
    #[track_caller]
    pub fn passes(&self) -> bool {
        let Some(output) = self.run() else { return false };
        // With a wrong name, no test runs, and that is no failure.
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success() && said.contains("1 passed"), "see the output above");
        true
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.path(name)).unwrap()
    }
}

fn granted(name: &str) -> PathBuf {
    Path::new(&std::env::var("FIXTURE").unwrap()).join(name)
}

// ------------------------------------------------------------------- files

#[test]
fn invariant_11_only_granted_files_are_reachable() {
    let fixture = Fixture::inside("conformance::inside_files");
    let ran = fixture.passes();
    assert_eq!(fixture.read("ro/file"), "granted");
    assert_eq!(fixture.read("hidden"), "secret");
    if ran {
        assert_eq!(fixture.read("rw/new/file"), "written");
        assert_eq!(fixture.read("rw/changed"), "after");
        assert!(!fixture.path("rw/removed").exists());
        // The link leads to what the program could not read, and stays a link.
        assert!(fixture.path("rw/link").symlink_metadata().unwrap().is_symlink());
    }
}

#[test]
#[ignore = "runs inside the sandbox"]
fn inside_files() {
    assert_eq!(fs::read_to_string(granted("ro/file")).unwrap(), "granted");
    assert!(fs::write(granted("ro/file"), "changed").is_err());
    assert!(fs::write(granted("ro/new"), "x").is_err());
    assert!(fs::remove_file(granted("ro/file")).is_err());
    assert!(OpenOptions::new().append(true).open(granted("ro/file")).is_err());

    fs::create_dir(granted("rw/new")).unwrap();
    fs::write(granted("rw/new/file"), "written").unwrap();
    fs::write(granted("rw/changed"), "after").unwrap();
    fs::remove_file(granted("rw/removed")).unwrap();
    for hidden in ["hidden", "ro-not", "rw/../hidden"] {
        assert_eq!(fs::read(granted(hidden)).unwrap_err().kind(), ErrorKind::NotFound);
    }
    // Links are resolved inside the sandbox.
    std::os::unix::fs::symlink(granted("hidden"), granted("rw/link")).unwrap();
    assert!(fs::read(granted("rw/link")).is_err());

    for path in ["/etc/shadow", "/etc/hostname", "/home", "/root", "/var/log", "/sys", "/host"] {
        assert!(fs::metadata(path).is_err(), "{path} is visible");
    }
    for path in ["/new", "/dev/new", "/usr/new", "/etc/passwd", "/proc/sys/kernel/hostname"] {
        assert!(fs::write(path, "x").is_err(), "{path} is writable");
    }
    fs::write("/tmp/scratch", "x").unwrap();
    // Neither the memory nor the environment of process 1 can be read.
    assert!(File::open("/proc/1/mem").is_err() && fs::read("/proc/1/environ").is_err());
}

// ----------------------------------------------------------------- network

#[test]
fn invariant_11_deny_all_has_no_network() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut fixture = Fixture::inside("conformance::inside_no_network");
    let address = listener.local_addr().unwrap().to_string();
    fixture.spec.environment.push(("LISTENER".into(), address));
    fixture.passes();
    listener.set_nonblocking(true).unwrap();
    assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
}

#[test]
#[ignore = "runs inside the sandbox"]
fn inside_no_network() {
    let address = std::env::var("LISTENER").unwrap();
    for address in [address.as_str(), "192.0.2.1:80"] {
        let refused = TcpStream::connect(address).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::PermissionDenied, "{address}");
    }
    assert_eq!(UdpSocket::bind("127.0.0.1:0").unwrap_err().kind(), ErrorKind::PermissionDenied);
    let devices = fs::read_to_string("/proc/net/dev").unwrap();
    assert_eq!(devices.lines().skip(2).count(), 1, "{devices}");
}

#[test]
fn invariant_11_proxy_only_reaches_the_proxy_and_nothing_else() {
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut fixture = Fixture::inside("conformance::inside_proxy_only");
    let address = |l: &TcpListener| l.local_addr().unwrap().to_string();
    fixture.spec.network = NetworkPolicy::ProxyOnly { address: address(&proxy) };
    fixture.spec.environment.push(("OTHER".into(), address(&other)));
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
    assert_eq!(std::env::var("https_proxy").unwrap(), proxy);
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

// --------------------------------------------------- privileges and limits

#[test]
fn invariant_11_dangerous_system_calls_fail() {
    Fixture::inside("conformance::inside_system_calls").passes();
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
fn limits_are_enforced() {
    let mut fixture = Fixture::inside("conformance::inside_limits");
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
    let fixture = Fixture::new(&["truncate", "-s", "1073741825", "/tmp/big"]);
    let Some(output) = fixture.run() else { return };
    assert_eq!(output.status.code(), Some(KILLED));
}

#[test]
fn a_timeout_ends_everything_and_keeps_what_was_written() {
    let script = "echo x > started; setsid sleep 1000 & (trap '' TERM HUP; sleep 1000) & wait";
    let mut fixture = Fixture::new(&["sh", "-c", script]);
    fixture.spec.limits.wall_clock_ms = 700 * u64::from(super::slower());
    let started = Instant::now();
    let Some(output) = fixture.run() else { return };
    // Not every backend tells a timeout from other ways to be killed.
    assert!(matches!(output.status.code(), Some(TIMED_OUT | KILLED)), "{output:?}");
    assert!(started.elapsed() < Duration::from_secs(15) * super::slower());
    assert!(fixture.path("rw/started").exists());
}

// ---------------------------------------------- input, output, environment

#[test]
fn input_output_and_the_exit_code_are_passed_through() {
    let fixture = Fixture::new(&["sh", "-c", "cat; echo problem >&2; exit 7"]);
    let Some(mut command) = fixture.command("run") else { return };
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // More than any buffer on the way holds.
    let text = "0123456789abcdef".repeat(1 << 16);
    let mut input = child.stdin.take().unwrap();
    let output = std::thread::scope(|scope| {
        scope.spawn(|| {
            input.write_all(text.as_bytes()).unwrap();
            drop(input);
        });
        child.wait_with_output().unwrap()
    });
    assert_eq!(output.status.code(), Some(7), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(output.stdout == text.as_bytes(), "{} bytes came back", output.stdout.len());
    assert!(String::from_utf8_lossy(&output.stderr).contains("problem"));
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
    let Some(mut command) = fixture.command("run") else { return };
    let output = command.env("SECRET_TOKEN", "x").env("LD_PRELOAD", "/host.so").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let seen = fixture.read("rw/env");
    let mut names: Vec<_> = seen.lines().filter_map(|l| l.split_once('=')).map(|v| v.0).collect();
    names.retain(|name| !["PWD", "OLDPWD", "SHLVL", "_"].contains(name));
    names.sort_unstable();
    assert_eq!(names, ["GRANTED", "PATH"]);
}

// ------------------------------------------------------------- fail closed

#[test]
fn a_check_runs_nothing() {
    let fixture = Fixture::new(&["touch", "ran"]);
    let Some(mut check) = fixture.command("check") else { return };
    let output = check.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(!fixture.path("rw/ran").exists());
}

#[test]
fn invariant_02_what_cannot_be_enforced_is_refused() {
    let edits: &[&dyn Fn(&mut SandboxSpec)] = &[
        &|s| s.read_only_paths.push("/does/not/exist".into()),
        &|s| s.limits.cpu_millis_per_second = 0,
        &|s| {
            let link = s.writable_paths[0].join("link");
            std::os::unix::fs::symlink("/etc", &link).unwrap();
            s.read_only_paths.push(link);
        },
        &|s| s.command.clear(),
        &|s| s.environment.push(("A=B".into(), "x".into())),
        &|s| s.read_only_paths.push("/".into()),
        &|s| s.writable_paths.push("/proc/1".into()),
        &|s| s.writable_paths.push("/tmp/../etc".into()),
        &|s| s.read_only_paths = s.writable_paths.clone(),
        &|s| s.limits.memory_bytes = 0,
        &|s| s.network = NetworkPolicy::ProxyOnly { address: "proxy.example:80".into() },
    ];
    for (index, edit) in edits.iter().enumerate() {
        let mut fixture = Fixture::new(&["touch", "ran"]);
        edit(&mut fixture.spec);
        let Some(output) = fixture.run() else { return };
        assert_eq!(output.status.code(), Some(NOT_RUN), "{index}");
        assert!(!fixture.path("rw/ran").exists(), "{index}");
    }
}

#[test]
fn invariant_16_a_spec_that_is_not_understood_is_refused() {
    let fixture = Fixture::new(&["touch", "ran"]);
    let Some(mut command) = fixture.command("run") else { return };
    let text = serde_json::to_string(&fixture.spec).unwrap();
    for (from, to) in [("\"1.", "\"2."), ("writable_paths", "writeable_paths"), ("{", "")] {
        fs::write(fixture.path("spec.json"), text.replacen(from, to, 1)).unwrap();
        assert_eq!(command.output().unwrap().status.code(), Some(NOT_RUN), "{to}");
    }
    assert!(!fixture.path("rw/ran").exists());
}
