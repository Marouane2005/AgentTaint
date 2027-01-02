#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_contracts::*;
use proptest::prelude::*;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Debug,
};

const V: ContractVersion = ContractVersion::CURRENT;

/// Round-trips the value, then checks that the same message with a future
/// major version is refused.
fn check_message<T: Serialize + DeserializeOwned + PartialEq + Debug>(message: T) {
    let mut json = serde_json::to_value(&message).unwrap();
    assert_eq!(serde_json::from_value::<T>(json.clone()).unwrap(), message);
    json["contract_version"] = json!("2.0");
    let error = serde_json::from_value::<T>(json).unwrap_err().to_string();
    assert!(error.contains("unsupported contract major version 2"), "{error}");
}

fn request() -> ActionRequest {
    let argument =
        TypedArgument { kind: ArgumentKind::Recipient, value: json!(["a@corp.example"]) };
    ActionRequest {
        contract_version: V,
        agent_id: "agent".into(),
        session_id: "s1".into(),
        operation: OperationKind::McpTool,
        target: "email.send".into(),
        arguments: BTreeMap::from([("to".into(), argument)]),
        declared_lineage: BTreeMap::from([("to".into(), vec!["s1/0".into()])]),
        observed_inputs: vec!["s1/0".into()],
    }
}

fn sub_span(label: TaintLabel) -> SubSpan {
    SubSpan {
        span: ArgumentSpan {
            pointer: "/0".into(),
            role: SpanRole::Recipient,
            text: "a@corp.example".into(),
            critical: true,
        },
        label,
        tainted: label == TaintLabel::Inferred,
        evidence: BTreeSet::from([EvidenceKind::Structural]),
        source_span_ids: BTreeSet::from(["s1/0".into()]),
        trusted_span_ids: BTreeSet::new(),
        confidence: 90,
    }
}

fn capability() -> CapabilityClaims {
    CapabilityClaims {
        contract_version: V,
        issuer: "kernel".into(),
        subject_agent: "lead".into(),
        session_id: "s1".into(),
        operations: vec![OperationKind::McpTool, OperationKind::HttpRequest],
        resources: BTreeSet::from([ResourceScope("https://api.example/*".into())]),
        budget: CapabilityBudget { max_calls: 10, max_children: 2, ..Default::default() },
        expires_at_ms: 1_000,
        revocation_id: "cap-root".into(),
        parents: vec![],
    }
}

#[test]
fn invariant_16_every_message_round_trips_and_rejects_unknown_majors() {
    let provenance = Provenance::from_sub_spans(vec![sub_span(TaintLabel::Inferred)]);
    let input = PolicyInput {
        contract_version: V,
        request: request(),
        risk: RiskTier::High,
        provenance: Some(ProvenanceReport {
            arguments: BTreeMap::from([("to".into(), provenance.clone())]),
            session_untrusted_seen: true,
        }),
        approval_validated: false,
        nonce: 7,
    };
    check_message(request());
    check_message(provenance);
    check_message(input);
    check_message(PolicyDecision::fail_closed(&request(), 1, "digest", "engine-panicked"));
    check_message(capability());
    check_message(ObservedInput {
        contract_version: V,
        session_id: "s1".into(),
        source: SourceKind::Email,
        trust: Trust::Untrusted,
        origin: "email.read".into(),
        content: "hello".into(),
    });
    check_message(AuditEvent {
        contract_version: V,
        sequence: 0,
        session_id: "s1".into(),
        kind: EventKind::Decision,
        payload_hash: sha256_hex("x"),
        previous_hash: GENESIS_HASH.into(),
        timestamp_ms: 5,
        decision_id: Some("d".into()),
    });
    check_message(ApprovalClaims {
        contract_version: V,
        decision_id: "d".into(),
        action_digest: "a".into(),
        session_id: "s1".into(),
        approver: "owner".into(),
        expires_at_ms: 9,
    });
    check_message(SandboxSpec {
        contract_version: V,
        agent_id: "agent".into(),
        session_id: "s1".into(),
        command: vec!["server".into()],
        working_dir: "/work".into(),
        environment: vec![],
        read_only_paths: vec!["/usr".into()],
        writable_paths: vec![],
        network: NetworkPolicy::ProxyOnly { address: "127.0.0.1:8080".into() },
        limits: ResourceLimits {
            memory_bytes: 1 << 20,
            max_processes: 4,
            cpu_millis_per_second: 500,
            wall_clock_ms: 1_000,
        },
    });

    let token = CapabilityToken { claims: capability(), signature: "00".into() };
    let mut json = serde_json::to_value(&token).unwrap();
    assert_eq!(serde_json::from_value::<CapabilityToken>(json.clone()).unwrap(), token);
    json["claims"]["contract_version"] = json!("2.0");
    assert!(serde_json::from_value::<CapabilityToken>(json).is_err());
}

#[test]
fn versions_accept_new_minors_and_reject_everything_else() {
    assert_eq!("1.99".parse::<ContractVersion>().unwrap().to_string(), "1.99");
    for bad in ["", "1", "0.9", "2.0", "1.", ".1", "1.x", "+1.0", "1.0.0", "99999.0"] {
        assert!(bad.parse::<ContractVersion>().is_err(), "{bad:?} was accepted");
    }
}

#[test]
fn a_question_about_a_file_reads_as_documented_and_nothing_else_does() {
    let link = FileAccess::Link { from: "/a".into(), to: "/b".into(), sha256: None };
    let line = r#"{"link":{"from":"/a","to":"/b","sha256":null}}"#;
    assert_eq!(serde_json::to_string(&link).unwrap(), line);
    assert_eq!(serde_json::from_str::<FileAccess>(line).unwrap(), link);
    for unknown in [r#"{"chmod":{"path":"/a"}}"#, r#"{"remove":{"path":"/a","force":true}}"#] {
        assert!(serde_json::from_str::<FileAccess>(unknown).is_err(), "{unknown}");
    }
}

#[test]
fn a_file_over_the_limit_has_no_digest() {
    assert_eq!(sha256_of_file(&b"abc"[..], 3).unwrap(), Some(sha256_hex("abc")));
    assert_eq!(sha256_of_file(&b"abcd"[..], 3).unwrap(), None);
}

#[test]
fn sandbox_spec_denies_network_by_default_and_rejects_typos() {
    let spec = json!({
        "contract_version": "1.0", "agent_id": "a", "session_id": "s", "command": ["x"],
        "working_dir": "/w",
        "limits": {"memory_bytes": 1, "max_processes": 1, "cpu_millis_per_second": 1, "wall_clock_ms": 1}
    });
    let parsed: SandboxSpec = serde_json::from_value(spec.clone()).unwrap();
    assert_eq!(parsed.network, NetworkPolicy::DenyAll);
    assert!(parsed.writable_paths.is_empty());
    let proxy = json!({"proxy_only": {"address": "127.0.0.1:8080", "ports": [443]}});
    for (name, value) in [("netwrok", json!("deny_all")), ("network", proxy)] {
        let mut wrong = spec.clone();
        wrong[name] = value;
        assert!(serde_json::from_value::<SandboxSpec>(wrong).is_err(), "{name}");
    }
}

#[test]
fn action_digest_ignores_key_order_and_covers_every_executed_field() {
    let mut a = request();
    let mut b = request();
    a.arguments.get_mut("to").unwrap().value = serde_json::from_str(r#"{"x":1,"y":[2]}"#).unwrap();
    b.arguments.get_mut("to").unwrap().value = serde_json::from_str(r#"{"y":[2],"x":1}"#).unwrap();
    assert_eq!(a.digest(), b.digest());

    let changes: [fn(&mut ActionRequest); 5] = [
        |r| r.agent_id = "other".into(),
        |r| r.session_id = "other".into(),
        |r| r.target = "other".into(),
        |r| r.operation = OperationKind::ShellExec,
        |r| r.arguments.get_mut("to").unwrap().value = json!("1"),
    ];
    for change in changes {
        let mut changed = a.clone();
        change(&mut changed);
        assert_ne!(changed.digest(), a.digest());
    }
}

#[test]
fn attenuation_refuses_every_kind_of_escalation() {
    let parent = capability();
    let child = CapabilityClaims {
        subject_agent: "worker".into(),
        operations: vec![OperationKind::HttpRequest],
        resources: BTreeSet::from([ResourceScope("https://api.example/v1/*".into())]),
        budget: CapabilityBudget { max_calls: 3, ..Default::default() },
        expires_at_ms: 900,
        revocation_id: "cap-child".into(),
        parents: vec!["cap-root".into()],
        ..parent.clone()
    };
    assert_eq!(parent.check_attenuation(&child), Ok(()));
    let limited = |max_tokens, max_cost_micros, max_network_bytes| {
        let budget = CapabilityBudget {
            max_tokens,
            max_cost_micros,
            max_network_bytes,
            ..child.budget.clone()
        };
        CapabilityClaims { budget, ..child.clone() }
    };
    // Where the parent has no limit, the child may have one or not.
    assert_eq!(parent.check_attenuation(&limited(Some(1), None, Some(0))), Ok(()));
    let mut thrifty = parent.clone();
    thrifty.budget = limited(Some(100), Some(200), Some(300)).budget;
    assert_eq!(thrifty.check_attenuation(&limited(Some(100), Some(0), Some(300))), Ok(()));
    for greedy in [
        limited(Some(101), Some(200), Some(300)),
        limited(Some(100), Some(201), Some(300)),
        limited(Some(100), Some(200), Some(301)),
        limited(None, Some(200), Some(300)),
        limited(Some(100), None, Some(300)),
        limited(Some(100), Some(200), None),
    ] {
        assert_eq!(thrifty.check_attenuation(&greedy), Err(AttenuationError::Budget));
    }

    type Escalate = fn(&mut CapabilityClaims);
    let escalations: [(Escalate, AttenuationError); 7] = [
        (|c| c.session_id = "s2".into(), AttenuationError::Session),
        (|c| c.operations.push(OperationKind::ShellExec), AttenuationError::Operation),
        (|c| c.resources = BTreeSet::from([ResourceScope("*".into())]), AttenuationError::Resource),
        (|c| c.budget.max_calls = 11, AttenuationError::Budget),
        (|c| c.budget.max_children = 3, AttenuationError::Budget),
        (|c| c.expires_at_ms = 1_001, AttenuationError::Expiry),
        (|c| c.parents.clear(), AttenuationError::Lineage),
    ];
    for (escalate, expected) in escalations {
        let mut greedy = child.clone();
        escalate(&mut greedy);
        assert_eq!(parent.check_attenuation(&greedy), Err(expected));
    }

    assert!(child.is_live(899, &BTreeSet::new()));
    assert!(!child.is_live(900, &BTreeSet::new()));
    assert!(!child.is_live(0, &BTreeSet::from(["cap-root".into()])), "parent revocation ignored");
}

fn label() -> impl Strategy<Value = TaintLabel> {
    prop_oneof![Just(TaintLabel::Unknown), Just(TaintLabel::Inferred), Just(TaintLabel::Known)]
}

fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        ".{0,8}".prop_map(Value::from),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::from),
            prop::collection::btree_map(".{0,4}", inner, 0..4)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

proptest! {
    #[test]
    fn join_is_a_lattice_meet_that_never_adds_trust(a in label(), b in label(), c in label()) {
        prop_assert_eq!(a.join(a), a);
        prop_assert_eq!(a.join(b), b.join(a));
        prop_assert_eq!(a.join(b).join(c), a.join(b.join(c)));
        prop_assert!(a.join(b) <= a && a.join(b) <= b);
        prop_assert_eq!(a.join(TaintLabel::Known), a);
        prop_assert_eq!(a.join(TaintLabel::Unknown), TaintLabel::Unknown);
    }

    #[test]
    fn argument_label_never_exceeds_any_sub_span(labels in prop::collection::vec(label(), 0..6)) {
        let provenance = Provenance::from_sub_spans(labels.iter().copied().map(sub_span).collect());
        prop_assert!(labels.iter().all(|l| provenance.label <= *l));
        prop_assert!(!labels.is_empty() || provenance.label == TaintLabel::Unknown);
        prop_assert_eq!(provenance.tainted, labels.contains(&TaintLabel::Inferred));
    }

    #[test]
    fn canonical_json_is_valid_and_lossless(value in json_value()) {
        let text = canonical_json(&value);
        let back: Value = serde_json::from_str(&text).unwrap();
        prop_assert_eq!(&back, &value);
        prop_assert_eq!(canonical_json(&back), text);
    }
}
