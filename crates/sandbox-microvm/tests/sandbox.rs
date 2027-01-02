//! The shared conformance suite in real machines, and what only this backend
//! promises.
//!
//! That takes `/dev/kvm`, and `AGENTTAINT_MICROVM` naming a machine file.
//! Without the variable these tests start no machine and say so: they check
//! that the backend refuses instead. With it, they fail if anything is missing.
//! `AGENTTAINT_SLOWER` stretches the time limits, for hosts that are virtual
//! themselves.
#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_contracts::*;
use agent_os_sandbox_microvm::{MachineConfig, MicrovmSandbox, Monitor, STAGE_ARGUMENT, probe};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

#[path = "../../../conformance/sandbox/mod.rs"]
mod conformance;
use conformance::Fixture;

const PROGRAM: &str = env!("CARGO_BIN_EXE_agenttaint-sandbox-microvm");
const NOT_RUN: Option<i32> = Some(125);

/// The machine file, if these tests are to start machines.
fn machine() -> Option<PathBuf> {
    let file = PathBuf::from(std::env::var_os("AGENTTAINT_MICROVM")?);
    let mut found = probe(&MachineConfig::load(&file).unwrap());
    found.retain(|_, support| !support.available);
    assert!(found.is_empty(), "AGENTTAINT_MICROVM is set, but no machine can start: {found:?}");
    Some(file)
}

/// For the conformance suite.
fn sandbox(verb: &str, spec: &Path) -> Option<Command> {
    let mut command = Command::new(PROGRAM);
    command.arg(verb).arg("--spec").arg(spec);
    if let Some(machine) = machine() {
        command.env("AGENTTAINT_MICROVM", machine);
        return Some(command);
    }
    eprintln!("no machine was started: AGENTTAINT_MICROVM is not set");
    let folder = tempfile::tempdir().unwrap();
    let machine = folder.path().join("machine.json");
    fs::write(&machine, serde_json::to_string(&nowhere()).unwrap()).unwrap();
    let output = command.arg("--machine").arg(machine).output().unwrap();
    assert_eq!(output.status.code(), NOT_RUN, "{output:?}");
    None
}

fn slower() -> u32 {
    std::env::var("AGENTTAINT_SLOWER").map_or(1, |factor| factor.parse().unwrap())
}

/// A machine whose parts do not exist.
fn nowhere() -> MachineConfig {
    let missing = PathBuf::from("/nowhere");
    MachineConfig {
        monitor: Monitor::Firecracker(missing.clone()),
        kernel: missing.clone(),
        system: missing.clone(),
        guest: missing,
        snapshot: None,
        patience_ms: 1000,
    }
}

// ----------------------------------------------------------- without a machine

#[test]
fn invariant_02_without_a_machine_nothing_runs() {
    let fixture = Fixture::new(&["touch", "ran"]);
    let mut sandbox = MicrovmSandbox::new(nowhere(), PROGRAM);
    let id = sandbox.create(&fixture.spec).unwrap();
    assert_eq!(sandbox.inspect(&id), Ok(SandboxStatus::Created));
    assert!(sandbox.run(&id).is_err(), "ran unconstrained");
    let error = sandbox.constrain(&id).unwrap_err();
    if !Path::new("/dev/kvm").exists() {
        let SandboxError::Unenforceable(reason) = &error else { panic!("{error}") };
        assert!(reason.contains("/dev/kvm"), "{reason}");
    }
    assert_eq!(sandbox.inspect(&id), Ok(SandboxStatus::Created));
    assert!(sandbox.run(&id).is_err(), "ran without a machine");
    assert!(!fixture.path("rw/ran").exists());
    sandbox.destroy(&id).unwrap();
    assert_eq!(sandbox.run(&id), Err(SandboxError::NotFound(id)));
}

#[test]
fn a_test_that_should_start_a_machine_fails_without_one() {
    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join("machine.json");
    fs::write(&file, serde_json::to_string(&nowhere()).unwrap()).unwrap();
    for (machine, reason) in [(file.as_path(), "no machine can start"), (Path::new(""), "Err")] {
        // This one passes if the program refuses to run anything.
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "conformance::invariant_02_what_cannot_be_enforced_is_refused"])
            .env("AGENTTAINT_MICROVM", machine)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(said.contains("1 failed") && said.contains(reason), "{output:?}");
    }
}

/// What the program starts itself with, to become the monitor.
fn stage(folder: &Path, program: &str, arguments: &[&str], launcher: u32) -> Command {
    let job = serde_json::json!({
        "launcher": launcher, "program": program, "arguments": arguments,
        "folder": folder, "readable": [program],
    });
    let mut command = Command::new(PROGRAM);
    command.arg(STAGE_ARGUMENT).env("AGENTTAINT_MICROVM_JOB", job.to_string());
    command
}

#[test]
fn invariant_11_the_monitor_is_confined_to_its_own_folder() {
    let fixture = Fixture::new(&[]);
    let own = fixture.path("rw");
    // Any program does: the limits are set before it starts.
    let cat = |path: &Path| -> Output {
        stage(&own, "/usr/bin/cat", &[path.to_str().unwrap()], std::process::id()).output().unwrap()
    };
    let output = cat(&own.join("removed"));
    assert_eq!(output.stdout, b"before", "{output:?}");
    for hidden in ["hidden", "ro/file"] {
        let output = cat(&fixture.path(hidden));
        assert!(!output.status.success() && output.stdout.is_empty(), "{output:?}");
    }
    // Started by somebody else, it could not notice that its launcher is gone.
    let output = stage(&own, "/usr/bin/cat", &[], 1).output().unwrap();
    assert_eq!(output.status.code(), NOT_RUN);
}

// ----------------------------------------------------------------- in machines

/// Stores a snapshot of a fresh machine, and a machine file that uses it.
fn snapshot(folder: &Path) -> Option<PathBuf> {
    let file = machine()?;
    let mut config = MachineConfig::load(&file).unwrap();
    config.snapshot = None;
    let snapshot = folder.join("snapshot");
    let output = Command::new(PROGRAM)
        .args(["snapshot", "--memory-mib", "640", "--machine"])
        .args([&file, &snapshot])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    config.snapshot = Some(snapshot);
    let file = folder.join("machine.json");
    fs::write(&file, serde_json::to_string(&config).unwrap()).unwrap();
    Some(file)
}

#[test]
fn invariant_11_a_restored_machine_keeps_its_own_identity() {
    let folder = tempfile::tempdir_in("/var/tmp").unwrap();
    let Some(machine) = snapshot(folder.path()) else {
        return assert!(sandbox("run", Path::new("/nowhere")).is_none());
    };
    // From one snapshot, for two agents and sessions with their own files and
    // their own proxies. A proxy answers once both machines have reached theirs,
    // so both run at the same time.
    let both = Arc::new(Barrier::new(2));
    let fixtures = ["first", "second"].map(|agent| {
        let mut fixture = Fixture::inside("inside_restored");
        // A larger one would start from the beginning.
        let program = fs::metadata(fixture.path("program/test")).unwrap().len();
        assert!(program < 120 << 20, "does not fit into the machine of the snapshot");
        fixture.spec.agent_id = agent.into();
        fixture.spec.session_id = format!("session of {agent}");
        fs::write(fixture.path("ro/agent"), agent).unwrap();
        fixture
    });
    let folders = [1, 0].map(|other: usize| fixtures[other].path("").display().to_string());
    let run = |(mut fixture, other): (Fixture, String)| {
        let (machine, both) = (machine.clone(), Arc::clone(&both));
        std::thread::spawn(move || {
            let agent = fixture.spec.agent_id.clone();
            let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = proxy.local_addr().unwrap().to_string();
            fixture.spec.network = NetworkPolicy::ProxyOnly { address };
            fixture.spec.environment.push(("OTHER".into(), other));
            let name = agent.clone();
            let server = std::thread::spawn(move || {
                let (mut connection, _) = proxy.accept().unwrap();
                let mut asked = String::new();
                connection.read_to_string(&mut asked).unwrap();
                both.wait();
                write!(connection, "proxy of {name}").unwrap();
                asked
            });
            let mut command = fixture.command("run").unwrap();
            // Succeeds only if the machine answered for this agent and session.
            let output = command.env("AGENTTAINT_MICROVM", machine).output().unwrap();
            let said = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success() && said.contains("1 passed"), "{output:?}");
            assert_eq!(server.join().unwrap(), agent, "the wrong machine used this proxy");
            let seen = fs::read_to_string(fixture.path("rw/seen")).unwrap();
            let mut seen = seen.lines().map(str::to_owned);
            assert_eq!(seen.next().unwrap(), agent);
            assert_eq!(seen.next().unwrap(), format!("proxy of {agent}"));
            // Each brought back its own file and nothing of the other.
            assert_eq!(fs::read_to_string(fixture.path("rw/by")).unwrap(), agent);
            assert_eq!(fs::read_dir(fixture.path("rw")).unwrap().count(), 4);
            let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
            let then: u64 = seen.next().unwrap().parse().unwrap();
            let late = u64::from(60 * slower());
            assert!(then <= now + 2 && then + late > now, "the clock is that of the snapshot");
            seen.next().unwrap()
        })
    };
    let runs: Vec<_> = fixtures.into_iter().zip(folders).map(run).collect();
    let drawn: Vec<String> = runs.into_iter().map(|run| run.join().unwrap()).collect();
    assert_ne!(drawn[0], drawn[1], "both drew the same random numbers");
    // It was never told who it is for, so there is nobody in it.
    let manifest = fs::read_to_string(folder.path().join("snapshot/agenttaint.json")).unwrap();
    assert!(!manifest.contains("first") && !manifest.contains("agent_id"));
}

#[test]
#[ignore = "runs inside the sandbox"]
fn inside_restored() {
    let fixture = PathBuf::from(std::env::var("FIXTURE").unwrap());
    let agent = fs::read_to_string(fixture.join("ro/agent")).unwrap();
    // Drawn first, while the machines still differ in nothing but their orders.
    let mut random = [0; 16];
    fs::File::open("/dev/urandom").unwrap().read_exact(&mut random).unwrap();
    // What the machine alone has, and what goes back to the host.
    for own in [Path::new("/tmp/by"), &fixture.join("rw/by")] {
        assert!(!own.exists(), "{} is there already", own.display());
        fs::write(own, &agent).unwrap();
    }
    let proxy = std::env::var("HTTP_PROXY").unwrap();
    let proxy = proxy.strip_prefix("http://").unwrap();
    let mut connection = std::net::TcpStream::connect(proxy).unwrap();
    connection.write_all(agent.as_bytes()).unwrap();
    connection.shutdown(std::net::Shutdown::Write).unwrap();
    let mut answer = String::new();
    connection.read_to_string(&mut answer).unwrap();
    // By now the other one has written its files as well.
    assert_eq!(fs::read_to_string("/tmp/by").unwrap(), agent);
    assert_eq!(fs::read_to_string(fixture.join("rw/by")).unwrap(), agent);
    assert!(!Path::new(&std::env::var("OTHER").unwrap()).exists(), "the other's files are here");
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    fs::write(fixture.join("rw/seen"), format!("{agent}\n{answer}\n{now}\n{random:?}\n")).unwrap();
}

#[test]
fn nothing_outlives_the_launcher() {
    let fixture = Fixture::new(&["sleep", "1000"]);
    let Some(mut command) = fixture.command("run") else { return };
    let mut launcher = command.stdin(Stdio::null()).spawn().unwrap();
    // The monitor is the only child it has.
    let parent = format!("PPid:\t{}\n", launcher.id());
    let is_child = |process: &PathBuf| {
        fs::read_to_string(process.join("status")).is_ok_and(|status| status.contains(&parent))
    };
    let limit = Instant::now() + Duration::from_secs(10) * slower();
    let monitor = loop {
        let mut processes = fs::read_dir("/proc").unwrap().map(|entry| entry.unwrap().path());
        if let Some(found) = processes.find(is_child) {
            break found;
        }
        assert!(Instant::now() < limit, "no monitor was started");
        std::thread::sleep(Duration::from_millis(5));
    };
    launcher.kill().unwrap();
    launcher.wait().unwrap();
    while monitor.exists() {
        assert!(Instant::now() < limit, "the monitor survived its launcher");
        std::thread::sleep(Duration::from_millis(5));
    }
}
