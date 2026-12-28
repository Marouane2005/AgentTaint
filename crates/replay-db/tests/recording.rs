#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_replay_db::{Recorder, Recording, Run, Step};
use serde_json::json;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;

fn run(first: u64) -> Run {
    Run { first, program: "1".into(), setup: json!({"a": 1}) }
}

fn step(first: u64, next: u64) -> Step {
    // Numbers have to come back exactly as they were.
    let call = json!({"text": "é\n\u{2028}", "n": [0.1, 1e23, 5e-324, 9007199254740993_u64]});
    Step { first, next, call, answers: vec![json!(first), json!(null)] }
}

#[test]
fn steps_are_found_by_the_events_they_led_to() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r");
    let mut recorder = Recorder::open(&path).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    recorder.start(&run(3)).unwrap();
    for (first, next) in [(3, 4), (4, 4), (4, 7)] {
        recorder.add(&step(first, next)).unwrap();
    }
    drop(recorder);
    // The gateway was killed in the middle of a line longer than one block.
    let mut file = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
    write!(file, "{{\"step\":{}", " ".repeat(200_000)).unwrap();
    assert_eq!(Recording::open(&path).unwrap().runs()[0].1.len(), 3);
    let mut recorder = Recorder::open(&path).unwrap();
    recorder.start(&run(9)).unwrap();
    recorder.add(&step(9, 10)).unwrap();

    let mut recording = Recording::open(&path).unwrap();
    assert_eq!(recording.runs().len(), 2);
    assert_eq!(recording.runs()[1].0, run(9));
    let found = [0, 2, 3, 4, 6, 7, 8, 9, 10].map(|sequence| recording.find(sequence));
    let expected =
        [None, None, Some((0, 0)), Some((0, 2)), Some((0, 2)), None, None, Some((1, 0)), None];
    assert_eq!(found, expected);
    let entry = recording.runs()[0].1[2];
    assert_eq!(recording.read(entry).unwrap(), step(4, 7));
}

#[test]
fn a_recording_with_a_gap_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r");
    let begin = serde_json::to_string(&json!({ "run": run(0) })).unwrap();
    let line = |first, next| serde_json::to_string(&json!({"step": step(first, next)})).unwrap();
    for (lines, expected) in [
        (vec![line(0, 1)], "line 1: no run began"),
        (vec![begin.clone(), line(1, 2)], "line 2: this step does not follow"),
        (vec![begin.clone(), line(0, 2), line(1, 2)], "line 3: this step does not follow"),
        (vec![begin.clone(), "{}".into()], "line 2"),
    ] {
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        let error = Recording::open(&path).err().unwrap().to_string();
        assert!(error.contains(expected), "{error}");
    }
}
