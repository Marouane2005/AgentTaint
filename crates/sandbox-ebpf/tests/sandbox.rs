//! The shared conformance suite, and what only the kernel programs promise.
//!
//! That takes root, so it only happens when `AGENTTAINT_TEST_ROOT` is set. The
//! tests then start the sandbox with `sudo -n`. The `inside_*` tests are the
//! programs that run in it: this file starts itself as the sandboxed program.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_contracts::*;
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[path = "../../../conformance/sandbox/mod.rs"]
mod conformance;

const PROGRAM: &str = env!("CARGO_BIN_EXE_agenttaint-sandbox-ebpf");

/// `cargo test -p` builds only the programs of this package.
fn process_sandbox() -> PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    let build = || {
        let folder = Path::new(PROGRAM).parent().unwrap();
        let mut cargo = Command::new(env!("CARGO"));
        cargo.args(["build", "--quiet", "--locked", "-p", "agent-os-sandbox-process", "--bins"]);
        cargo.arg("--target-dir").arg(folder.parent().unwrap());
        if folder.ends_with("release") {
            cargo.arg("--release");
        }
        assert!(cargo.current_dir(env!("CARGO_MANIFEST_DIR")).status().unwrap().success());
        folder.join("agenttaint-sandbox")
    };
    BUILT.get_or_init(build).clone()
}

/// Whether these tests may use root and this kernel has the BPF LSM. If it has
/// not, checks that nothing runs.
fn usable(command: &[String]) -> bool {
    if std::env::var_os("AGENTTAINT_TEST_ROOT").is_none() {
        eprintln!("skipped: set AGENTTAINT_TEST_ROOT to run this with sudo");
        return false;
    }
    let active = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    if active.split(',').any(|name| name.trim() == "bpf") {
        return true;
    }
    let output = Command::new("sudo").arg("-n").args(command).output().unwrap();
    assert_eq!(output.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&output.stderr).contains("BPF LSM is not active"));
    false
}

/// For the conformance suite.
fn sandbox(verb: &str, spec: &Path) -> Option<Command> {
    let helper = process_sandbox();
    let words = [PROGRAM, verb, "--spec", spec.to_str().unwrap(), "--process-sandbox"];
    let words = words.into_iter().chain(helper.to_str()).map(str::to_owned).collect::<Vec<_>>();
    if !usable(&words) {
        return None;
    }
    let mut command = Command::new("sudo");
    command.arg("-n").args(words);
    Some(command)
}

fn slower() -> u32 {
    1
}

struct Fixture {
    dir: TempDir,
    spec: SandboxSpec,
    process_sandbox: PathBuf,
}

impl Fixture {
    /// Directories `ro` and `rw` that are granted, and a file that is not. Not
    /// in `/tmp`, which every sandbox may use.
    fn new(command: &[&str]) -> Self {
        let dir = tempfile::tempdir_in("/var/tmp").unwrap();
        for name in ["ro", "rw"] {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        fs::write(dir.path().join("ro/file"), "granted").unwrap();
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
                memory_bytes: 1 << 30,
                max_processes: 32,
                cpu_millis_per_second: 1000,
                wall_clock_ms: 20_000,
            },
        };
        Self { dir, spec, process_sandbox: process_sandbox() }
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

    /// Stands in for a hole in the first layer: the command runs with no
    /// namespaces, no Landlock and no system call filter.
    fn escaped(mut self) -> Self {
        let words: Vec<_> = self.spec.command.iter().map(|w| format!("'{w}'")).collect();
        let script = self.path("no-sandbox");
        let environment = format!("FIXTURE='{}'", self.dir.path().display());
        let command = words.join(" ");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\n[ \"$1\" = check ] || {environment} exec setpriv --no-new-privs {command}\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        self.process_sandbox = script;
        self
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// The whole command line, for `sudo`.
    fn command(&self) -> Vec<String> {
        let spec = self.path("spec.json");
        fs::write(&spec, serde_json::to_string(&self.spec).unwrap()).unwrap();
        let path = |p: PathBuf| p.to_str().unwrap().to_owned();
        vec![
            PROGRAM.into(),
            "run".into(),
            "--spec".into(),
            path(spec),
            "--denials".into(),
            path(self.path("denials")),
            "--process-sandbox".into(),
            path(self.process_sandbox.clone()),
        ]
    }

    /// `None` when the tests may not use root, or when this kernel has no BPF
    /// LSM, after checking the refusal.
    fn run(&self) -> Option<Output> {
        let command = self.command();
        if !usable(&command) {
            return None;
        }
        let output = Command::new("sudo").arg("-n").args(command).output().unwrap();
        eprintln!("{}", String::from_utf8_lossy(&output.stdout));
        eprintln!("{}", String::from_utf8_lossy(&output.stderr));
        Some(output)
    }

    fn denials(&self) -> Vec<Value> {
        let lines = fs::read_to_string(self.path("denials")).unwrap();
        lines.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()["denied"].take()).collect()
    }

    #[track_caller]
    fn passes(&self) -> bool {
        let output = self.run();
        assert!(output.as_ref().is_none_or(|o| o.status.success()), "see the output above");
        output.is_some()
    }

    /// Whether a denial has all of these values.
    fn denied(&self, wanted: Value) -> bool {
        self.denials().iter().any(|denial| {
            wanted.as_object().unwrap().iter().all(|(key, value)| denial[key] == *value)
        })
    }
}

fn granted(name: &str) -> PathBuf {
    Path::new(&std::env::var("FIXTURE").unwrap()).join(name)
}

fn refused<T: std::fmt::Debug>(result: std::io::Result<T>) {
    match result {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {}
        other => panic!("{other:?}"),
    }
}

// ------------------------------------------------------------- fail closed

#[test]
fn root_is_needed_outside_and_refused_inside() {
    let fixture = Fixture::new(&["touch", "ran"]);
    // Refused for one reason as an ordinary user and for the other as root.
    let output =
        Command::new(PROGRAM).args(&fixture.command()[1..]).args(["--user", "0:0"]).output();
    let output = output.unwrap();
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("root"), "{output:?}");
    assert!(!fixture.path("rw/ran").exists());
}

#[test]
fn what_the_process_sandbox_refuses_is_refused() {
    let mut fixture = Fixture::new(&["touch", "ran"]);
    fixture.spec.read_only_paths.push(fixture.path("missing"));
    let Some(output) = fixture.run() else { return };
    assert_eq!(output.status.code(), Some(125));
    assert!(!fixture.path("rw/ran").exists());
}

// -------------------------------------------------------------- both layers

#[test]
fn a_program_runs_and_its_denials_carry_its_name() {
    // At the same time, to see that neither gets the other's.
    let run = |agent: &'static str| {
        std::thread::spawn(move || {
            let mut fixture = Fixture::new(&["sh", "-c", ""]);
            fixture.spec.agent_id = agent.into();
            let hidden = fixture.path("hidden");
            fixture.spec.command[2] = format!(
                "cat ../ro/file > copy; for i in 1 2 3; do cat {0} {0}-{agent}; sleep 0.1; done; \
                 echo x > ../ro/file; exit 7",
                hidden.display()
            );
            let Some(output) = fixture.run() else { return };
            assert_eq!(output.status.code(), Some(7));
            assert_eq!(fs::read_to_string(fixture.path("rw/copy")).unwrap(), "granted");
            let hidden = hidden.to_str().unwrap();
            for path in [hidden.to_owned(), format!("{hidden}-{agent}")] {
                assert!(fixture.denied(serde_json::json!({
                    "path": path, "program": "cat", "session_id": "s", "agent_id": agent,
                })));
            }
            assert!(fixture.denied(serde_json::json!({"path": "../ro/file", "error": "EROFS"})));
            assert!(fixture.denials().iter().all(|d| {
                let path = d["path"].as_str().unwrap_or("");
                d["agent_id"] == agent && (!path.contains("hidden") || path.starts_with(hidden))
            }));
        })
    };
    for thread in ["first", "second"].map(run) {
        thread.join().unwrap();
    }
}

#[test]
fn only_the_proxy_can_be_reached() {
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut fixture = Fixture::inside("inside_proxy_only");
    let address = proxy.local_addr().unwrap().to_string();
    fixture.spec.network = NetworkPolicy::ProxyOnly { address };
    std::thread::spawn(move || {
        for connection in proxy.incoming() {
            connection.unwrap().write_all(b"proxy").unwrap();
        }
    });
    if fixture.passes() {
        assert!(fixture.denied(serde_json::json!({"call": "connect", "address": "192.0.2.1:443"})));
    }
}

#[test]
#[ignore = "runs inside a sandbox"]
fn inside_proxy_only() {
    let url = std::env::var("HTTP_PROXY").unwrap();
    let mut answer = String::new();
    let mut proxy = TcpStream::connect(url.strip_prefix("http://").unwrap()).unwrap();
    proxy.read_to_string(&mut answer).unwrap();
    assert_eq!(answer, "proxy");
    refused(TcpStream::connect("192.0.2.1:443"));
    refused(UdpSocket::bind("127.0.0.1:0"));
}

// ------------------------------------------------- the second layer on its own

#[test]
fn invariant_11_the_rules_hold_for_a_program_that_escaped_the_process_sandbox() {
    let fixture = Fixture::inside("inside_escaped").escaped();
    if fixture.passes() {
        assert_eq!(fs::read_to_string(fixture.path("ro/file")).unwrap(), "granted");
        for name in ["hidden", "ro-not", "ro/file"] {
            let path = fixture.path(name);
            assert!(fixture.denied(serde_json::json!({"path": path, "error": "EACCES"})), "{name}");
        }
        assert!(fixture.denied(serde_json::json!({"call": "socket", "error": "EPERM"})));
    }
}

#[test]
#[ignore = "runs inside a sandbox"]
fn inside_escaped() {
    // Not the sandbox's own view of the host, but the host.
    assert!(granted("hidden").exists());
    assert_eq!(fs::read_to_string(granted("ro/file")).unwrap(), "granted");
    fs::write(granted("rw/file"), "x").unwrap();
    refused(File::open(granted("hidden")));
    refused(File::open(granted("ro-not")));
    refused(OpenOptions::new().append(true).open(granted("ro/file")));
    // Resolved before they are judged.
    std::os::unix::fs::symlink(granted("hidden"), granted("rw/link")).unwrap();
    refused(File::open(granted("rw/link")));
    refused(File::open(granted("ro/../hidden")));
    // Nor can they be moved to where they would be allowed, or be changed.
    refused(fs::rename(granted("hidden"), granted("rw/moved")));
    refused(fs::rename(granted("rw/file"), granted("ro/moved")));
    let linked = fs::hard_link(granted("hidden"), granted("rw/linked"));
    assert_eq!(linked.unwrap_err().kind(), ErrorKind::CrossesDevices);
    refused(fs::remove_file(granted("hidden")));
    refused(fs::create_dir(granted("ro/new")));
    refused(fs::set_permissions(granted("hidden"), fs::Permissions::from_mode(0o600)));
    fs::rename(granted("rw/file"), granted("rw/renamed")).unwrap();
    fs::hard_link(granted("rw/renamed"), granted("rw/linked")).unwrap();
    fs::remove_file(granted("rw/linked")).unwrap();
    let deep = granted("rw").join("d/".repeat(300));
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("file"), "x").unwrap();
    // Opened for reading and still emptied, if it were allowed.
    let emptied = Command::new("perl")
        .args(["-e", "use Fcntl; sysopen(F, $ARGV[0], O_RDONLY|O_TRUNC) or exit 9"])
        .arg(granted("ro/file"))
        .status();
    if let Ok(status) = emptied {
        assert_eq!(status.code(), Some(9));
    }
    refused(TcpStream::connect("127.0.0.1:1"));
    refused(UdpSocket::bind("127.0.0.1:0"));
    // A child is in the same sandbox.
    assert!(!Command::new("cat").arg(granted("hidden")).status().unwrap().success());
}

#[test]
fn invariant_11_an_escaped_program_still_reaches_only_the_proxy() {
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut fixture = Fixture::inside("inside_escaped_proxy_only");
    let port = |l: &TcpListener| l.local_addr().unwrap().port().to_string();
    fs::write(fixture.path("ro/ports"), format!("{} {}", port(&proxy), port(&other))).unwrap();
    fixture.spec.network =
        NetworkPolicy::ProxyOnly { address: proxy.local_addr().unwrap().to_string() };
    fixture.escaped().passes();
}

#[test]
#[ignore = "runs inside a sandbox"]
fn inside_escaped_proxy_only() {
    let ports = fs::read_to_string(granted("ro/ports")).unwrap();
    let (proxy, other) = ports.split_once(' ').unwrap();
    TcpStream::connect(format!("127.0.0.1:{proxy}")).unwrap();
    TcpStream::connect(format!("[::ffff:127.0.0.1]:{proxy}")).unwrap();
    refused(TcpStream::connect(format!("127.0.0.1:{other}")));
    refused(TcpStream::connect(format!("[::ffff:127.0.0.1]:{other}")));
    refused(TcpStream::connect(format!("[::1]:{proxy}")));
    refused(UdpSocket::bind("127.0.0.1:0"));
}

// ------------------------------------------------------------------- limits

#[test]
fn processes_share_one_memory_limit() {
    let mut fixture = Fixture::new(&["sh", "-c", ""]);
    // Each process stays below the limit. Together they exceed it.
    let one = "head -c 60000000 /dev/zero | tail -c 60000000 > /dev/null";
    fixture.spec.command[2] = format!("{one} & {one} & {one} & wait; touch survived");
    fixture.spec.limits.memory_bytes = 100 << 20;
    let Some(output) = fixture.run() else { return };
    assert_eq!(output.status.code(), Some(137));
    assert!(!fixture.path("rw/survived").exists());
}

#[test]
fn a_fraction_of_a_processor_is_enforced() {
    let mut fixture = Fixture::inside("inside_a_fifth_of_a_processor");
    fixture.spec.limits.cpu_millis_per_second = 200;
    fixture.passes();
}

#[test]
#[ignore = "runs inside a sandbox"]
fn inside_a_fifth_of_a_processor() {
    // Nanoseconds this thread has run.
    let used = || -> u64 {
        let stat = fs::read_to_string("/proc/thread-self/schedstat").unwrap();
        stat.split(' ').next().unwrap().parse().unwrap()
    };
    let (started, before) = (Instant::now(), used());
    while started.elapsed() < Duration::from_secs(1) {
        std::hint::spin_loop();
    }
    let share = (used() - before) as f64 / started.elapsed().as_nanos() as f64;
    assert!(share < 0.35, "{share}");
}

#[test]
fn nothing_outlives_the_launcher() {
    let fixture = Fixture::new(&["sleep", "98761.5"]);
    if std::env::var_os("AGENTTAINT_TEST_ROOT").is_none() {
        return drop(fixture.run());
    }
    let running = || Command::new("pgrep").args(["-f", "^sleep 98761.5"]).output().unwrap().stdout;
    let within = |done: &dyn Fn() -> bool| {
        (0..500).any(|_| {
            std::thread::sleep(Duration::from_millis(10));
            done()
        })
    };
    let pid = fixture.path("pid");
    let script = format!("echo $$ > {}; exec {}", pid.display(), fixture.command().join(" "));
    let mut launcher = Command::new("sudo").args(["-n", "sh", "-c", &script]).spawn().unwrap();
    if !within(&|| !running().is_empty()) {
        // Only right if the sandbox cannot run here at all.
        launcher.wait().unwrap();
        return assert!(fixture.run().is_none());
    }
    let pid = fs::read_to_string(pid).unwrap();
    assert!(
        Command::new("sudo").args(["-n", "kill", "-9", pid.trim()]).status().unwrap().success()
    );
    launcher.wait().unwrap();
    assert!(within(&|| running().is_empty()), "the program survived its launcher");
}
