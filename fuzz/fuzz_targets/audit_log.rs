//! A signed log with changed bytes. Only the original may pass.
#![no_main]

use agent_os_audit_log::{AuditLog, SigningKey, verify_log};
use agent_os_contracts::{AuditSink, EventKind};
use libfuzzer_sys::fuzz_target;
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::LazyLock;

const FILES: [&str; 3] = ["log", "log.head", "log.checkpoints"];

struct Sample {
    dir: tempfile::TempDir,
    key: SigningKey,
    files: [Vec<u8>; 3],
}

impl Sample {
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
}

static SAMPLE: LazyLock<Sample> = LazyLock::new(|| {
    let dir = tempfile::tempdir().unwrap();
    let key = SigningKey::from_bytes(&[7; 32]);
    let mut log = AuditLog::open(&dir.path().join("log"), key.clone(), 2, 0, |_| {}).unwrap();
    for n in 0..5 {
        log.append("s", EventKind::InputObserved, &json!({"n": n}), None, n).unwrap();
    }
    let files = FILES.map(|name| fs::read(dir.path().join(name)).unwrap());
    Sample { dir, key, files }
});

fuzz_target!(|edits: Vec<(u8, u16, u8, Option<u8>)>| {
    let sample = &*SAMPLE;
    let mut files = sample.files.clone();
    for (file, at, how, byte) in edits.into_iter().take(16) {
        let file = &mut files[usize::from(file % 3)];
        let at = usize::from(at) % (file.len() + 1);
        match (how % 3, byte) {
            (0, Some(byte)) => file.insert(at, byte),
            (1, Some(byte)) if at < file.len() => file[at] = byte,
            (2, _) => file.truncate(at),
            _ if at < file.len() => _ = file.remove(at),
            _ => {}
        }
    }
    for (name, bytes) in FILES.iter().zip(&files) {
        fs::write(sample.path(name), bytes).unwrap();
    }
    let result = verify_log(&sample.path("log"), &sample.key.verifying_key(), &[]);
    if files == sample.files {
        result.unwrap();
    } else if files[0] != sample.files[0] || files[1].trim_ascii() != sample.files[1].trim_ascii() {
        assert!(result.is_err(), "{files:?}");
    }
});
