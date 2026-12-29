//! What the checker accepts and refuses, and what migration keeps.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_contracts::{OperationKind, POLICY_SCHEMA, SpanRole};
use agent_os_policy_dsl::{check, compile, migrate, render};

fn said(source: &str) -> String {
    render(source, &check(source).1)
}

fn refused(source: &str, expected: &str) {
    let (policy, found) = check(source);
    let said = render(source, &found);
    assert!(policy.is_none() && said.contains(expected), "{source}\n{said}");
}

const EVERYTHING: &str = r#"
// Two names for the same thing.
let outside = registrable_domain is unverified or recipient in [tainted, unverified];
let deploy = target in ["deploy", "release \"now\""] and tier in [medium, high];

block no-deploys when deploy and not agent is "lead";
guard "ask first" when outside and (sandboxed or not approval_validated);
allow docs when operation is http_request and every destination in ["Docs.example"]
  and not influenced;
confirm big when some destination in ["a@b.example"] or reaches message;
permit notes accepts tainted message when operation is ipc_send;
allow reading when operation is file_open and path_root is trusted and not influenced;
"#;

#[test]
fn a_policy_uses_every_construct() {
    let cedar = compile(EVERYTHING).unwrap();
    assert_eq!(said(EVERYTHING), "");
    for expected in [
        r#"@id("ask first")"#,
        r#"[Operation::"deploy", Operation::"release \"now\""].contains(resource)"#,
        r#"["docs.example"].containsAll(context.destinations)"#,
        r#"["mcp_tool", "ipc_send"].contains(context.operation)"#,
        r#"!(principal == Agent::"lead")"#,
    ] {
        assert!(cedar.contains(expected), "{expected}\n{cedar}");
    }
}

#[test]
fn the_example_in_the_readme_compiles() {
    let example = include_str!("../README.md").split("```").nth(1).unwrap();
    let source = example.strip_prefix("policy\n").unwrap();
    assert_eq!(said(source), "");
    assert_eq!(compile(source).unwrap().matches("@id").count(), 4);
}

#[test]
fn mistakes_are_told_with_their_place() {
    assert_eq!(
        said("\n  block x when influensed;"),
        "2:16: influensed is neither a fact nor a \
        condition defined above; did you mean influenced?\n"
    );
    for (source, expected) in [
        ("allow when influenced;", "expected a name for the rule"),
        ("allow x when;", "expected a condition"),
        ("allow x when true", "expected `;`"),
        ("deny x;", "a rule starts with block"),
        ("block x when tier is urgent;", "urgent is not one of low, medium, high"),
        ("block x when tier is \"low\";", "\"low\" is not one of"),
        ("block x when recipient is known;", "known is not one of present, trusted"),
        ("block x when influenced is trusted;", "influenced is true or false"),
        ("block x when target is deploy;", "write \"deploy\", in quotes"),
        ("block x when reaches space;", "space is not one of network"),
        ("block x when \"text\";", "expected a condition"),
        ("block x when target is \"a\nb\";", "this text has no end"),
        ("block x when target is \"a\\nb\";", "can follow a backslash"),
        ("block x when influenced & true;", "'&' has no meaning here"),
        ("block x; confirm x;", "there is another rule called x"),
        ("let a = b; let b = true; block x when a;", "b is neither a fact"),
        ("let a = a; block x when a;", "a is neither a fact"),
        ("let tier = true; block x when tier;", "tier is already taken"),
        ("let a = true; let a = false; block x when a;", "a is already taken"),
        ("allow x accepts tainted space when true;", "space is not one of"),
        ("block x when path is trusted;", "write \"trusted\", in quotes"),
        ("block x when programs is \"git\";", "did you mean program?"),
        ("block x when path is \"src\";", "\"src\" is not a full path"),
        ("block x when path is \"\";", "\"\" is not a full path"),
        ("block x when path is \"/srv/\";", "\"/srv/\" is not a full path"),
        ("block x when path is \"//srv\";", "\"//srv\" is not a full path"),
        ("block x when path in [\"/srv\", \"/srv/../etc\"];", "\"/srv/../etc\" is not a full path"),
        ("block x when program is \"/usr/./bin/git\";", "\"/usr/./bin/git\" is not a full path"),
        ("block x when program is \"\";", "\"\" is not a full path"),
        ("block x when destination_port is 443;", "write \"443\", in quotes"),
        ("block x when destination_port is \"0\";", "\"0\" is not a port"),
        ("block x when destination_port is \"0443\";", "\"0443\" is not a port"),
        ("block x when destination_port is \"65536\";", "\"65536\" is not a port"),
        ("block x when destination_port is \"https\";", "\"https\" is not a port"),
    ] {
        refused(source, expected);
    }
    // The root folder is a path, and a program can go by its name alone.
    let fine = "block x when path is \"/\" or program in [\"git\", \"./run\", \"/usr/bin/git\"]
      or destination_port in [\"1\", \"65535\"];";
    assert_eq!(said(fine), "");
    // One broken rule does not hide the next.
    assert_eq!(said("block x when; block y when tier is no; block z;").lines().count(), 2);
}

#[test]
fn a_rule_that_lets_tainted_input_through_has_to_say_so() {
    refused("allow all;", "accepts tainted network, message, file_write, process, credential_read");
    refused("allow x when operation is ipc_send;", "lets untrusted input reach message.");
    refused("permit x when operation is file_open and tier is low;", "reach credential_read");
    refused(
        "allow x accepts tainted network when operation is shell_exec;",
        "reach file_write, process",
    );
    // Whichever way it is put.
    refused("let ok = influenced or tier is low; allow x when ok and reaches network;", "reach");
    refused("allow x when not (influenced and tier is high) and operation is ipc_send;", "reach");
    for fine in [
        "allow x when not influenced;",
        "allow x when approval_validated;",
        "allow x when tier is low and not (influenced or sandboxed);",
        "let clean = not influenced; allow x when reaches network and clean;",
        "allow x accepts tainted message when operation is ipc_send;",
        "confirm x; block y; guard z;",
    ] {
        assert_eq!(said(fine), "", "{fine}");
        assert!(compile(fine).is_ok());
    }
}

#[test]
fn what_makes_no_sense_is_a_warning() {
    for (source, expected) in [
        ("block x when tier is low and tier is high;", "1:7: warning: x never matches"),
        ("block x when influenced and not influenced;", "never matches"),
        ("let a = true; block x;", "1:5: warning: no rule uses a"),
        (
            "allow x accepts tainted network when operation is ipc_send and not influenced;",
            "tainted input cannot reach network",
        ),
    ] {
        assert!(said(source).contains(expected), "{}", said(source));
        assert!(compile(source).is_ok());
    }
}

#[test]
fn the_size_of_a_policy_is_bounded() {
    let deep = |n: usize| format!("block x when {}true{};", "(".repeat(n), ")".repeat(n));
    assert!(compile(&deep(60)).is_ok());
    refused(&deep(65), "nested too deeply");
    refused(&deep(200_000), "nested too deeply");
    refused(&format!("block x when {} true;", "not ".repeat(200_000)), "nested too deeply");

    // Each doubles the one before.
    let mut doubling = String::from("let a0 = influenced;");
    for n in 1..60 {
        doubling += &format!("let a{n} = a{} or a{};", n - 1, n - 1);
    }
    refused(&(doubling + "block x when a59;"), "has more than 1000 tests");

    // The largest rule still loads, and one with many open questions ends soon.
    let targets: Vec<_> = (0..1000).map(|n| format!("target is \"t{n}\"")).collect();
    let started = std::time::Instant::now();
    let largest = format!("block x when {};", targets.join(" or "));
    let cedar = compile(&largest).unwrap();
    assert_eq!(cedar_policy::PolicySet::from_str(&cedar).unwrap().policies().count(), 1);
    let hard: Vec<_> =
        (0..400).map(|n| format!("(target is \"t{n}\" or agent is \"a{n}\")")).collect();
    refused(&format!("allow x when {} and not target is \"t0\";", hard.join(" and ")), "reach");
    assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
}

use std::str::FromStr;

#[test]
fn the_words_are_those_of_the_schema_and_the_contracts() {
    let facts: Vec<_> = POLICY_SCHEMA
        .lines()
        .filter_map(|line| line.trim().split_once(": Bool,").map(|(name, _)| name))
        .collect();
    assert_eq!(facts.len(), 15);
    for fact in facts {
        assert!(compile(&format!("block x when {fact};")).is_ok(), "{fact}");
    }
    let count = |kind: &str| POLICY_SCHEMA.matches(kind).count();
    // Four of the sets are for roles and destinations.
    assert_eq!(agent_os_policy_dsl::ir::lists().count(), count(": Set<String>,") - 4);
    let name = |value: serde_json::Value| value.as_str().unwrap().to_owned();
    for role in [SpanRole::Scheme, SpanRole::PathSegment, SpanRole::Ambiguous] {
        let role = name(serde_json::to_value(role).unwrap());
        assert!(compile(&format!("block x when {role} is present;")).is_ok(), "{role}");
    }
    let spawn = name(serde_json::to_value(OperationKind::AgentSpawn).unwrap());
    assert!(compile(&format!("block x when operation is {spawn};")).is_ok());
}

#[test]
fn cedar_becomes_a_policy_that_reads_well() {
    let cedar = r#"
        @id("freeze") forbid (principal, action, resource == Operation::"deploy");
        @id("lead only") permit (principal == Agent::"lead", action == Action::"execute", resource)
          when { context.tier == "LOW" } unless { context.influenced };
        @id("ask") permit (principal, action in [Action::"execute_with_confirmation"], resource)
          when { ["LOW", "HIGH"].contains(context.tier) && (context.sandboxed == false ||
                 (if context.denylisted then true else context.tier != "HIGH")) };
        @id("open") permit (principal is Agent, action, resource);"#;
    let expected = r#"block freeze
  when target is "deploy";

allow "lead only"
  when agent is "lead" and tier is low and not influenced;

confirm ask
  when tier in [low, high] and (not sandboxed or (denylisted and true) or (not denylisted and not tier is high));

permit open
  accepts tainted network, message, file_write, process, credential_read;
"#;
    assert_eq!(migrate(cedar).unwrap(), expected);
}

#[test]
fn cedar_that_has_no_counterpart_is_named() {
    let policy = |head: &str, body: &str| format!("@id(\"p\") {head} when {{ {body} }};");
    let any = "forbid (principal, action, resource)";
    for (cedar, expected) in [
        (policy(any, "context.nonce == 1"), "p: cannot be expressed"),
        (policy(any, "context has tier"), "context"),
        (policy(any, "context.tier like \"H*\""), "like"),
        (policy(any, "context.tier == \"URGENT\""), "URGENT"),
        (policy(any, "resource == Agent::\"x\""), "Agent"),
        (policy(any, "action == Action::\"execute\""), "Action"),
        (policy(any, "1 < 2"), "<"),
        (policy("forbid (principal, action == Action::\"other\", resource)", "true"), "other"),
        (
            policy(
                "forbid (principal, action == Action::\"execute_with_confirmation\", resource)",
                "true",
            ),
            "its action",
        ),
        (policy("forbid (principal == User::\"x\", action, resource)", "true"), "its scope"),
        ("forbid (principal, action, resource);".to_owned(), "policy 1 has no @id"),
        ("forbid (principal".to_owned(), ""),
        ("@id(\"t\") forbid (principal == ?principal, action, resource);".to_owned(), "templates"),
    ] {
        let error = migrate(&cedar).unwrap_err();
        assert!(error.contains(expected), "{cedar}\n{error}");
    }
}
