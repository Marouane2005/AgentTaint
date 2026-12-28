//! What a guest that was taken over sends back as the changed files.
#![no_main]

use agent_os_contracts::SandboxSpec;
use agent_os_sandbox_microvm::take_back;
use libfuzzer_sys::fuzz_target;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::sync::LazyLock;

static DIR: LazyLock<tempfile::TempDir> = LazyLock::new(|| {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("read")).unwrap();
    for name in ["read/file", "secret"] {
        fs::write(dir.path().join(name), "kept").unwrap();
    }
    dir
});

static SPEC: LazyLock<SandboxSpec> =
    LazyLock::new(|| serde_json::from_str(include_str!("../seeds/sandbox_spec/machine")).unwrap());

/// Also what the guest closed to its owner.
fn remove(folder: &Path) {
    fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
    for entry in fs::read_dir(folder).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            remove(&entry.path());
        }
    }
    fs::remove_dir_all(folder).unwrap();
}

fuzz_target!(|input: &[u8]| {
    let base = DIR.path();
    let work = base.join("work");
    fs::create_dir(&work).unwrap();
    fs::write(work.join("file"), "before").unwrap();
    symlink("../read", work.join("link")).unwrap();
    let _ = take_back(base, &SPEC, input);
    remove(&work);
    assert_eq!(fs::read_dir(base).unwrap().count(), 2);
    assert_eq!(fs::read_dir(base.join("read")).unwrap().count(), 1);
    for name in ["read/file", "secret"] {
        assert_eq!(fs::read(base.join(name)).unwrap(), b"kept");
    }
});
