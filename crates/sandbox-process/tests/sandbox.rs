//! The shared conformance suite, and what only this backend promises.
//!
//! The `inside_*` tests are the programs that run in the sandbox: this file
//! starts itself as the sandboxed program. On a host that cannot isolate, every
//! test asserts that the sandbox refuses to run instead.
#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_contracts::*;
use agent_os_sandbox_process::{Ending, ProcessSandbox, probe};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch, apply_filter};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[path = "../../../conformance/sandbox/mod.rs"]
mod conformance;

const HELPER: &str = env!("CARGO_BIN_EXE_agenttaint-sandbox");

fn host_isolates() -> bool {
    static ANSWER: OnceLock<bool> = OnceLock::new();
    *ANSWER.get_or_init(|| {
        let support = probe(Path::new(HELPER));
        eprintln!("host support: {support:?}");
        support.values().all(|s| s.available)
    })
}

/// For the conformance suite.
fn sandbox(verb: &str, spec: &Path) -> Option<Command> {
    let mut command = Command::new(HELPER);
    command.arg(verb).arg("--spec").arg(spec);
    if !host_isolates() {
        assert_eq!(command.output().unwrap().status.code(), Some(125));
        return None;
    }
    Some(command)
}

fn slower() -> u32 {
    1
}

#[test]
fn the_rules_can_be_read() {
    let fixture = Fixture::new(&["/bin/true"]);
    let path = fixture.dir.path().join("spec.json");
    fs::write(&path, serde_json::to_string(&fixture.spec).unwrap()).unwrap();
    let printed = Command::new(HELPER).args(["rules", "--spec"]).arg(path).output().unwrap();
    let rules: serde_json::Value = serde_json::from_slice(&printed.stdout).unwrap();
    let has = |list: &str, item: &str| rules[list].as_array().unwrap().iter().any(|i| i == item);
    let folder = |name| fixture.dir.path().join(name).to_str().unwrap().to_owned();
    assert!(has("readable", &folder("ro")) && has("readable", "/usr"));
    assert!(has("writable", &folder("rw")) && !has("writable", &folder("ro")));
    assert!(has("system_calls", "openat") && !has("system_calls", "ptrace"));
    assert!(rules["connect"].is_null());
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

// --------------------------------------------------------------- processes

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
