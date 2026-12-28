//! The file a replay reads.
#![no_main]

use agent_os_replay_db::Recording;
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static DIR: LazyLock<tempfile::TempDir> = LazyLock::new(|| tempfile::tempdir().unwrap());

fuzz_target!(|input: &[u8]| {
    let path = DIR.path().join("recording");
    std::fs::write(&path, input).unwrap();
    let Ok(mut recording) = Recording::open(&path) else { return };
    let entries: Vec<_> = recording.runs().iter().flat_map(|(_, steps)| steps.clone()).collect();
    for entry in entries {
        let _ = recording.read(entry);
    }
    let _ = recording.find(3);
});
