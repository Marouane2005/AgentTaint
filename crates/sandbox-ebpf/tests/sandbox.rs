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
    with_policy: bool,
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
        Self { dir, spec, process_sandbox: process_sandbox(), with_policy: false }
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

    /// Also gives the running sandbox a new policy. `RW` stands for the folder
    /// it may write to.
    fn policy(&mut self, source: &str) {
        self.with_policy = true;
        let source = source.replace("RW", self.path("rw").to_str().unwrap());
        fs::write(self.path("next"), source).unwrap();
        fs::rename(self.path("next"), self.path("policy")).unwrap();
    }

    /// The whole command line, for `sudo`.
    fn command(&self) -> Vec<String> {
        let spec = self.path("spec.json");
        fs::write(&spec, serde_json::to_string(&self.spec).unwrap()).unwrap();
        let path = |p: PathBuf| p.to_str().unwrap().to_owned();
        let policy = self.with_policy.then(|| ["--policy".into(), path(self.path("policy"))]);
        let command = vec![
            PROGRAM.into(),
            "run".into(),
            "--spec".into(),
            path(spec),
            "--denials".into(),
            path(self.path("denials")),
            "--process-sandbox".into(),
            path(self.process_sandbox.clone()),
        ];
        command.into_iter().chain(policy.into_iter().flatten()).collect()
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

    /// The reports of this kind so far.
    fn reports(&self, kind: &str) -> Vec<Value> {
        let lines = fs::read_to_string(self.path("denials")).unwrap_or_default();
        let start = format!("{{\"{kind}\":");
        let whole = lines.split_inclusive('\n').filter(|line| line.ends_with('\n'));
        // There can be very many of another kind.
        whole
            .filter(|line| line.starts_with(&start))
            .map(|line| serde_json::from_str::<Value>(line).unwrap()[kind].take())
            .collect()
    }

    fn denials(&self) -> Vec<Value> {
        self.reports("denied")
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
                let wanted = serde_json::json!({
                    "path": path, "program": "cat", "session_id": "s", "agent_id": agent,
                });
                assert!(fixture.denied(wanted), "{:?}", fixture.denials());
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

// --------------------------------------------------------- rules of a policy

const RULES: &str = r#"
block secrets when operation in [file_open, file_write] and path is "RW/keep/secrets";
block unread when operation is file_open and path is "RW/unread";
block unwritten when operation is file_write and path is "RW/unwritten";
block tool when operation is shell_exec and program in ["RW/tool", "RW/shell"];
block nested when operation is file_open and
    (path is "RW/t" and not path is "RW/t/a" or path is "RW/t/a/b" and not path is "RW/t/a/b/c");
"#;
/// Below `rw/t`, and whether `nested` refuses to read a file there.
const NESTED: &[(&str, bool)] = &[
    ("t", true),
    ("t/ab", true),
    ("t/a", false),
    ("t/a/bc", false),
    ("t/a/b", true),
    ("t/a/b/cd", true),
    ("t/a/b/c", false),
    ("t/a/b/c/d", false),
];

#[test]
fn invariant_11_rules_of_a_policy_hold_with_and_without_the_process_sandbox() {
    for is_escaped in [false, true] {
        let mut fixture = Fixture::inside("inside_rules");
        fixture.policy(RULES);
        let rw = fixture.path("rw");
        for folder in ["keep/secrets/empty", "t/ab", "t/a/bc", "t/a/b/cd", "t/a/b/c/d"] {
            fs::create_dir_all(rw.join(folder)).unwrap();
        }
        for file in ["keep/secrets/key", "keep/secrets-not", "unread", "unwritten", "plain"] {
            fs::write(rw.join(file), "content").unwrap();
        }
        for (folder, _) in NESTED {
            fs::write(rw.join(folder).join("file"), "content").unwrap();
        }
        fs::copy(fs::canonicalize("/bin/sh").unwrap(), rw.join("shell")).unwrap();
        let of = |shell: &Path| format!("#!{}\nexit 0\n", shell.display());
        fs::write(rw.join("tool"), of(Path::new("/bin/sh"))).unwrap();
        fs::write(rw.join("other-tool"), of(Path::new("/bin/sh"))).unwrap();
        fs::write(rw.join("uses-shell"), of(&rw.join("shell"))).unwrap();
        for program in ["tool", "other-tool", "uses-shell"] {
            fs::set_permissions(rw.join(program), fs::Permissions::from_mode(0o755)).unwrap();
        }
        if is_escaped {
            fixture = fixture.escaped();
        }
        if !fixture.passes() {
            return;
        }
        let policy = fixture.reports("policy").remove(0);
        assert_eq!((&policy["version"], &policy["agent_id"]), (&1.into(), &"agent".into()));
        assert_eq!(
            policy["rules"][0],
            serde_json::json!({
                "rule": "secrets", "kernel": ["read", "write"],
            })
        );
        for (path, rule) in [
            ("keep/secrets/key", "secrets"),
            ("keep/secrets/new", "secrets"),
            ("keep", "secrets"),
            ("unread", "unread"),
            ("unwritten", "unwritten"),
            ("tool", "tool"),
            ("shell", "tool"),
            ("t/a/b/file", "nested"),
        ] {
            assert!(
                fixture.denied(serde_json::json!({
                    "path": rw.join(path), "rule": rule, "policy_version": 1, "session_id": "s",
                })),
                "{path}"
            );
        }
    }
}

#[test]
#[ignore = "runs inside a sandbox"]
fn inside_rules() {
    let rw = |name: &str| granted("rw").join(name);
    let write = |name: &str| OpenOptions::new().write(true).open(rw(name));
    let link = |from: &str, to: &str| fs::hard_link(rw(from), rw(to));
    let rename = |from: &str, to: &str| fs::rename(rw(from), rw(to));

    refused(File::open(rw("keep/secrets/key")));
    refused(write("keep/secrets/key"));
    refused(fs::read_dir(rw("keep/secrets")));
    refused(File::create(rw("keep/secrets/new")));
    assert!(!rw("keep/secrets/new").exists());
    refused(fs::create_dir(rw("keep/secrets/new")));
    refused(std::os::unix::fs::symlink("/", rw("keep/secrets/new")));
    refused(std::os::unix::net::UnixListener::bind(rw("keep/secrets/new")));
    refused(fs::remove_file(rw("keep/secrets/key")));
    refused(fs::remove_dir(rw("keep/secrets/empty")));
    refused(fs::set_permissions(rw("keep/secrets/key"), fs::Permissions::from_mode(0o666)));
    refused(link("keep/secrets/key", "keep/secrets/new"));
    // Not under another name either, nor with the folders above it.
    refused(rename("keep/secrets/key", "moved"));
    refused(rename("keep/secrets", "moved"));
    refused(rename("keep", "moved"));
    refused(rename("plain", "keep/secrets/new"));
    std::os::unix::fs::symlink(rw("keep/secrets"), rw("link")).unwrap();
    refused(File::open(rw("link/key")));
    refused(File::open(rw("keep/../keep/secrets/key")));
    // A name that only starts like it.
    fs::read(rw("keep/secrets-not")).unwrap();
    rename("keep/secrets-not", "keep/secrets-2").unwrap();

    refused(File::open(rw("unread")));
    refused(OpenOptions::new().read(true).write(true).open(rw("unread")));
    refused(rename("unread", "moved"));
    refused(link("unread", "moved"));
    write("unread").unwrap();
    fs::remove_file(rw("unread")).unwrap();

    fs::read(rw("unwritten")).unwrap();
    refused(write("unwritten"));
    refused(nix::unistd::truncate(&rw("unwritten"), 0).map_err(std::io::Error::from));
    refused(rename("unwritten", "moved"));
    refused(rename("plain", "unwritten"));
    refused(fs::remove_file(rw("unwritten")));

    refused(Command::new(rw("tool")).status());
    refused(Command::new(rw("uses-shell")).status());
    assert!(Command::new(rw("other-tool")).status().unwrap().success());

    for (folder, is_refused) in NESTED {
        let read = fs::read(rw(folder).join("file"));
        assert_eq!(read.is_err(), *is_refused, "{folder}: {read:?}");
    }
    // What no rule is about, also when it has no name any more.
    let plain = File::open(rw("plain")).unwrap();
    fs::remove_file(rw("plain")).unwrap();
    fs::read(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&plain))).unwrap();
    rename("t/a/b/c/d/file", "t/a/b/c/d/new").unwrap();
}

/// The rules cannot give back what the spec refuses.
#[test]
fn invariant_02_a_policy_grants_nothing() {
    let mut fixture = Fixture::inside("inside_escaped");
    let all = "network, message, file_write, process, credential_read";
    fixture.policy(&format!("permit all accepts tainted {all};"));
    fixture.escaped().passes();
}

#[test]
fn invariant_02_nothing_runs_with_a_policy_that_cannot_be_used() {
    let mut fixture = Fixture::new(&["touch", "ran"]);
    std::os::unix::fs::symlink("ro", fixture.path("rw/link")).unwrap();
    for (policy, reason) in [
        ("block", "1:6:"),
        ("block x when operation is file_open and path is \"RW/link/file\";", "leads to"),
    ] {
        fixture.policy(policy);
        let Some(output) = fixture.run() else { return };
        assert_eq!(output.status.code(), Some(125));
        assert!(String::from_utf8_lossy(&output.stderr).contains(reason), "{reason}");
    }
    fs::remove_file(fixture.path("policy")).unwrap();
    assert_eq!(fixture.run().unwrap().status.code(), Some(125));
    assert!(!fixture.path("rw/ran").exists() && fixture.reports("policy").is_empty());
}

fn wait_for(what: &str, done: impl Fn() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(15), "{what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Runs the sandbox and, at the same time, `change`.
fn while_it_runs(mut fixture: Fixture, change: impl FnOnce(&mut Fixture)) -> Option<Fixture> {
    let command = fixture.command();
    if !usable(&command) {
        return None;
    }
    let mut child = Command::new("sudo").arg("-n").args(command).spawn().unwrap();
    change(&mut fixture);
    assert!(child.wait().unwrap().success(), "see the output above");
    Some(fixture)
}

#[test]
fn invariant_11_a_new_policy_counts_for_a_program_that_runs() {
    let mut fixture = Fixture::inside("inside_a_changing_policy");
    fs::write(fixture.path("rw/file"), "content").unwrap();
    let blocked = "block now when operation is file_open and path is \"RW/file\";";
    fixture.policy("block nothing when operation is file_open and path is \"RW/none\";");
    let ran = while_it_runs(fixture, |fixture| {
        wait_for("start", || fixture.path("rw/started").exists());
        fixture.policy(blocked);
        wait_for("version 2", || fixture.path("rw/is-refused").exists());
        // A mistake, and a file that may be half written: the rules stay.
        fixture.policy("block");
        wait_for("first refusal", || fixture.reports("policy_refused").len() == 1);
        fs::write(fixture.path("policy"), "").unwrap();
        wait_for("second refusal", || fixture.reports("policy_refused").len() == 2);
        fs::remove_file(fixture.path("policy")).unwrap();
        wait_for("third refusal", || fixture.reports("policy_refused").len() == 3);
        fs::write(fixture.path("rw/still"), "").unwrap();
        wait_for("answer", || fixture.path("rw/still-refused").exists());
        fixture.policy("");
    });
    let Some(fixture) = ran else { return };
    let versions = |kind| -> Vec<u64> {
        fixture.reports(kind).iter().map(|report| report["version"].as_u64().unwrap()).collect()
    };
    assert_eq!(versions("policy"), [1, 2, 3]);
    assert_eq!(versions("policy_refused"), [2, 2, 2]);
    assert!(fixture.denied(serde_json::json!({"rule": "now", "policy_version": 2})));
}

#[test]
#[ignore = "runs inside a sandbox"]
fn inside_a_changing_policy() {
    let rw = |name: &str| granted("rw").join(name);
    fs::read(rw("file")).unwrap();
    fs::write(rw("started"), "").unwrap();
    wait_for("the rule", || fs::read(rw("file")).is_err());
    refused(File::open(rw("file")));
    fs::write(rw("is-refused"), "").unwrap();
    wait_for("the question", || rw("still").exists());
    refused(File::open(rw("file")));
    fs::write(rw("still-refused"), "").unwrap();
    wait_for("no rule", || fs::read(rw("file")).is_ok());
}

/// One version refuses it with a rule for the file, the next with one for its
/// folder, and both have so many entries that writing them takes a while. The
/// flood of denials must not hold the next version off either.
#[test]
fn invariant_11_no_change_of_the_policy_opens_a_gap() {
    let version = |number: usize| {
        let secret = ["RW/secrets", "RW/secrets/key"][number % 2];
        let others: Vec<_> = (0..1500).map(|n| format!("\"RW/{}/{n}\"", number % 3)).collect();
        let paths = others.join(", ");
        format!("block v{number} when operation is file_open and path in [\"{secret}\", {paths}];")
    };
    let mut fixture = Fixture::inside("inside_no_gap");
    fs::create_dir(fixture.path("rw/secrets")).unwrap();
    fs::write(fixture.path("rw/secrets/key"), "secret").unwrap();
    fs::write(fixture.path("rw/free"), "content").unwrap();
    fixture.policy(&version(0));
    fixture.spec.limits.wall_clock_ms = 120_000;
    let ran = while_it_runs(fixture, |fixture| {
        wait_for("start", || fixture.path("rw/started").exists());
        for number in 1..=30 {
            fixture.policy(&version(number));
            wait_for(&format!("version {}", number + 1), || {
                fixture.reports("policy").len() > number
            });
        }
        fs::write(fixture.path("rw/stop"), "").unwrap();
    });
    let Some(fixture) = ran else { return };
    assert!(fixture.reports("policy_refused").is_empty());
}

#[test]
#[ignore = "runs inside a sandbox"]
fn inside_no_gap() {
    let rw = |name: &str| granted("rw").join(name);
    fs::write(rw("started"), "").unwrap();
    let (secret, free, stop) = (rw("secrets/key"), rw("free"), rw("stop"));
    std::thread::scope(|scope| {
        for _ in 0..3 {
            scope.spawn(|| {
                while !stop.exists() {
                    for _ in 0..200 {
                        refused(File::open(&secret));
                        File::open(&free).unwrap();
                    }
                }
            });
        }
    });
}

/// Renames to names that do not exist yet, to ones that do, and swaps two.
fn renames(folder: &Path) {
    let at = |name: &str| folder.join(name);
    fs::write(at("file"), "file").unwrap();
    fs::rename(at("file"), at("new-file")).unwrap();
    fs::create_dir(at("folder")).unwrap();
    fs::rename(at("folder"), at("new-folder")).unwrap();
    fs::rename(at("new-file"), at("new-folder/file")).unwrap();
    fs::write(at("other"), "other").unwrap();
    let (one, two) = (at("new-folder/file"), at("other"));
    use nix::fcntl::{AT_FDCWD, RenameFlags, renameat2};
    renameat2(AT_FDCWD, &one, AT_FDCWD, &two, RenameFlags::RENAME_EXCHANGE).unwrap();
    assert_eq!(fs::read_to_string(&two).unwrap(), "file");
    fs::rename(&one, &two).unwrap();
    assert_eq!(fs::read_to_string(&two).unwrap(), "other");
}

/// The kernel asks the programs about every process of the host.
#[test]
fn files_can_be_renamed_inside_and_outside_while_a_policy_holds() {
    let mut fixture = Fixture::inside("inside_renames");
    fixture.policy(
        "block held when operation in [file_open, file_write] and path is \"RW/held/file\";",
    );
    fs::create_dir_all(fixture.path("rw/held")).unwrap();
    fs::create_dir(fixture.path("outside")).unwrap();
    while_it_runs(fixture, |fixture| {
        wait_for("start", || fixture.path("rw/started").exists());
        renames(&fixture.path("outside"));
        // The rule is for the sandbox only.
        fs::write(fixture.path("rw/held/file"), "").unwrap();
        fs::rename(fixture.path("rw/held"), fixture.path("rw/moved")).unwrap();
        fs::rename(fixture.path("rw/moved"), fixture.path("rw/held")).unwrap();
        fs::write(fixture.path("rw/stop"), "").unwrap();
    });
}

#[test]
#[ignore = "runs inside a sandbox"]
fn inside_renames() {
    let rw = granted("rw");
    fs::create_dir(rw.join("inside")).unwrap();
    renames(&rw.join("inside"));
    fs::write(rw.join("started"), "").unwrap();
    wait_for("the renames outside", || rw.join("stop").exists());
    refused(fs::rename(rw.join("held"), rw.join("elsewhere")));
    refused(fs::rename(rw.join("inside/other"), rw.join("held/file")));
}

/// None of this happens by itself. If it did, the programs must not take what
/// they cannot find for "no rule".
#[test]
fn invariant_02_what_the_kernel_programs_cannot_find_is_refused() {
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = proxy.local_addr().unwrap().to_string();
    // The version that counts, what it has rules about, and the rules.
    for map in ["ACTIVE", "CLASSES", "RULES"] {
        let mut fixture = Fixture::inside("inside_lost_rules");
        fixture.policy(
            "block files when operation in [file_open, file_write] and path is \"RW/none\";
             block programs when operation is shell_exec and program is \"/none\";
             block ports when operation is http_request and destination_port is \"9\";",
        );
        fs::write(fixture.path("rw/free"), "content").unwrap();
        fs::write(fixture.path("ro/proxy"), &address).unwrap();
        fixture.spec.network = NetworkPolicy::ProxyOnly { address: address.clone() };
        let ran = while_it_runs(fixture, |fixture| {
            wait_for("start", || fixture.path("rw/started").exists());
            let emptied = Command::new("sudo")
                .args(["-n", "env", &format!("MAP={map}")])
                .arg(format!("FIXTURE={}", fixture.dir.path().display()))
                .arg(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "as_root_empty_a_map"])
                .status();
            assert!(emptied.unwrap().success());
        });
        let Some(fixture) = ran else { return };
        let path = fixture.path("rw/free");
        assert!(fixture.denied(serde_json::json!({"path": path, "error": "EACCES", "rule": null})));
    }
}

#[test]
#[ignore = "runs as root next to a sandbox"]
fn as_root_empty_a_map() {
    use aya::maps::{Array, LpmTrie, Map, MapData, MapInfo};
    let (fixture, name) = (std::env::var("FIXTURE").unwrap(), std::env::var("MAP").unwrap());
    let processes = fs::read_dir("/proc").unwrap().map(|entry| entry.unwrap().path());
    let of_fixture = processes.filter(|process| {
        fs::read(process.join("cmdline"))
            .is_ok_and(|words| String::from_utf8_lossy(&words).contains(&fixture))
    });
    let files = of_fixture.filter_map(|process| fs::read_dir(process.join("fdinfo")).ok());
    let lines = files.flatten().filter_map(|file| fs::read_to_string(file.ok()?.path()).ok());
    let id = lines
        .filter_map(|lines| {
            let id = lines.lines().find_map(|line| line.strip_prefix("map_id:"))?.trim().parse();
            id.ok()
        })
        .find(|id| MapInfo::from_id(*id).unwrap().name_as_str() == Some(&name))
        .unwrap();
    let map = MapData::from_id(id).unwrap();
    if name == "RULES" {
        let mut rules = LpmTrie::<_, [u8; 256], u32>::try_from(Map::LpmTrie(map)).unwrap();
        let keys: Vec<_> = rules.keys().map(Result::unwrap).collect();
        assert!(!keys.is_empty());
        keys.iter().for_each(|key| rules.remove(key).unwrap());
    } else {
        let mut bytes = Array::<_, u8>::try_from(Map::Array(map)).unwrap();
        (0..bytes.len()).for_each(|index| bytes.set(index, 0, 0).unwrap());
    }
}

#[test]
#[ignore = "runs inside a sandbox"]
fn inside_lost_rules() {
    let free = granted("rw/free");
    let proxy = fs::read_to_string(granted("ro/proxy")).unwrap();
    // Each of these is allowed as long as the rules are there.
    let tries: [(&str, &dyn Fn() -> std::io::Result<()>); 6] = [
        ("read", &|| File::open(&free).map(drop)),
        ("write", &|| OpenOptions::new().write(true).open(&free).map(drop)),
        ("rename", &|| fs::rename(&free, &free)),
        ("change", &|| fs::set_permissions(&free, fs::Permissions::from_mode(0o644))),
        ("run", &|| Command::new("true").status().map(drop)),
        ("connect", &|| TcpStream::connect(&proxy).map(drop)),
    ];
    for (what, attempt) in tries {
        attempt().unwrap_or_else(|e| panic!("{what}: {e}"));
    }
    fs::write(granted("rw/started"), "").unwrap();
    for (what, attempt) in tries {
        let is_refused = || attempt().is_err_and(|e| e.kind() == ErrorKind::PermissionDenied);
        wait_for(what, is_refused);
        assert!(is_refused(), "{what}");
    }
}

#[test]
fn invariant_11_rules_about_connections_name_what_they_refuse() {
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = proxy.local_addr().unwrap();
    // Behind the proxy, the gateway decides. Only a rule against every
    // connection counts there. In the process sandbox, Landlock refuses all
    // others before a rule is asked.
    for (rule, name, is_escaped) in [
        ("destination_port is \"443\"", "inside_no_https", true),
        ("true", "inside_cut_off", false),
        ("true", "inside_cut_off", true),
    ] {
        let mut fixture = Fixture::inside(name);
        fixture.policy(&format!("block net when operation is http_request and {rule};"));
        fs::write(fixture.path("ro/proxy"), address.to_string()).unwrap();
        fixture.spec.network = NetworkPolicy::ProxyOnly { address: address.to_string() };
        if is_escaped {
            fixture = fixture.escaped();
        }
        if !fixture.passes() {
            return;
        }
        let refused =
            if name == "inside_cut_off" { address.to_string() } else { "192.0.2.1:443".into() };
        assert!(fixture.denied(serde_json::json!({
            "call": "connect", "address": refused, "rule": "net", "policy_version": 1,
        })));
    }
}

#[test]
#[ignore = "runs inside a sandbox"]
fn inside_no_https() {
    TcpStream::connect(fs::read_to_string(granted("ro/proxy")).unwrap()).unwrap();
    refused(TcpStream::connect("192.0.2.1:443"));
}

#[test]
#[ignore = "runs inside a sandbox"]
fn inside_cut_off() {
    let proxy = fs::read_to_string(granted("ro/proxy")).unwrap();
    refused(TcpStream::connect(&proxy));
    refused(TcpStream::connect(proxy.replace("127.0.0.1", "[::ffff:127.0.0.1]")));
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
