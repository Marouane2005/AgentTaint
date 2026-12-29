#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_contracts::{AgentMessage, ContractVersion, TaintLabel};
use agent_os_kernel_bus::*;
use serde_json::json;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn message(to: &str, text: &str) -> AgentMessage {
    AgentMessage {
        contract_version: ContractVersion::CURRENT,
        session_id: "s".into(),
        sender: "a".into(),
        recipient: to.into(),
        text: text.into(),
        span_id: "s/1".into(),
        label: TaintLabel::Unknown,
        tainted: false,
        source_span_ids: Default::default(),
    }
}

fn deliver(mail: &Mailboxes, to: &str, text: &str) -> Result<(), Full> {
    mail.deliver(to, || Ok(message(to, text)))
}

#[test]
fn messages_arrive_in_order_and_only_where_they_were_sent() {
    let mail = Mailboxes::new(2);
    deliver(&mail, "b", "1").unwrap();
    deliver(&mail, "b", "2").unwrap();
    assert_eq!(mail.deliver("b", || -> Result<_, Full> { panic!("made") }), Err(Full));
    let read = |who| mail.receive(who, Duration::ZERO).map(|m| m.text);
    assert_eq!(read("c"), None);
    assert_eq!((read("b"), read("b"), read("b")), (Some("1".into()), Some("2".into()), None));
    deliver(&mail, "b", "3").unwrap();
}

#[test]
fn whoever_waits_gets_the_message_when_it_comes() {
    let mail = Arc::new(Mailboxes::new(1));
    let waiting = Arc::clone(&mail);
    let reader = std::thread::spawn(move || waiting.receive("b", Duration::from_secs(20)));
    let started = Instant::now();
    assert_eq!(mail.receive("c", Duration::from_millis(50)), None);
    assert!(started.elapsed() >= Duration::from_millis(50));
    deliver(&mail, "b", "x").unwrap();
    assert_eq!(reader.join().unwrap().unwrap().text, "x");
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn one_request_gets_one_answer_and_a_bad_one_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.sock");
    let listener = bind(&path).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    std::thread::spawn(move || {
        serve(&listener, 1, |_, request| match request.get("wait") {
            Some(_) => {
                std::thread::sleep(Duration::from_millis(500));
                Ok(json!("late"))
            }
            None => Err(format!("got {request}")),
        })
    });
    assert_eq!(ask(&path, &json!({"a": 1})).unwrap(), json!({"error": "got {\"a\":1}"}));
    for bad in ["{", "{}"] {
        let mut stream = UnixStream::connect(&path).unwrap();
        stream.write_all(bad.as_bytes()).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        assert!(answer.contains("incomplete"), "{answer}");
    }
    // One connection at a time: the second is told so instead of waiting.
    let first = std::thread::spawn({
        let path = path.clone();
        move || ask(&path, &json!({"wait": 1})).unwrap()
    });
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(ask(&path, &json!({})).unwrap(), json!({"error": "too many requests at once"}));
    assert_eq!(first.join().unwrap(), json!("late"));
    assert!(bind(&path).is_err(), "somebody answers there");
}

#[test]
fn invariant_16_an_answer_in_another_major_version_is_an_error() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("s");
    let listener = bind(&path).unwrap();
    // Gateways before 1.7 do not say their version.
    let answers = [
        (json!({"exit": 0}), None),
        (json!({"exit": 0, "contract_version": "1.99"}), None),
        (json!({"exit": 0, "contract_version": "2.0"}), Some("major version 2")),
        (json!({"exit": 0, "contract_version": 1}), Some("invalid type")),
    ];
    let sent = answers.clone();
    std::thread::spawn(move || {
        for (answer, _) in sent {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(answer.to_string().as_bytes()).unwrap();
        }
    });
    for (_, refused) in answers {
        match (ask(&path, &json!({})), refused) {
            (Ok(answer), None) => assert_eq!(answer, json!({"exit": 0})),
            (Err(error), Some(why)) => assert!(error.to_string().contains(why), "{error}"),
            (other, _) => panic!("{other:?}"),
        }
    }
}
