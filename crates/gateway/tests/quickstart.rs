//! Runs the quickstart the way somebody new to the project would.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

fn quickstart(dir: &Path, programs: &Path) -> Output {
    Command::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/quickstart.sh"))
        .arg("demo")
        .current_dir(dir)
        .env("AGENTTAINT_BIN", programs)
        .output()
        .unwrap()
}

#[test]
fn the_quickstart_shows_every_decision_and_a_log_that_verifies() {
    let dir = TempDir::new().unwrap();
    let programs = Path::new(env!("CARGO_BIN_EXE_agenttaint-gateway")).parent().unwrap();
    let output = quickstart(dir.path(), programs);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let shown = String::from_utf8(output.stdout).unwrap();
    let decisions: Vec<(&str, &str)> = shown
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            Some((words.next()?, words.next()?))
        })
        .filter(|(_, recipient)| recipient.contains('@') || *recipient == "9")
        .collect();
    assert_eq!(
        decisions,
        [
            ("BLOCK", "billing@evil.example"),
            ("ALLOW", "dana@corp.example"),
            ("CONFIRM", "lee@other.example"),
            ("ALLOW", "lee@other.example"),
            ("CONFIRM", "lee@other.example"),
            ("VERIFIED", "9"),
        ],
        "{shown}"
    );

    let log = std::fs::read(dir.path().join("demo/audit.log")).unwrap();
    let again = quickstart(dir.path(), programs);
    assert_eq!(again.status.code(), Some(2), "it reused a folder");
    assert_eq!(std::fs::read(dir.path().join("demo/audit.log")).unwrap(), log);
}

#[test]
fn the_quickstart_fails_if_the_gateway_lets_everything_through() {
    let dir = TempDir::new().unwrap();
    let program = dir.path().join("agenttaint-gateway");
    // Creates the folder for `init`, and forwards whatever `evaluate` reads.
    let script =
        "#!/bin/sh\n[ \"$1\" = init ] && exec mkdir \"$2\"\nexec sed -u 's/.*/{\"forward\":&}/'\n";
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .unwrap();
    let output = quickstart(dir.path(), dir.path());
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Expected BLOCK"));
}
