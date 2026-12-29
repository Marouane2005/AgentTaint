//! What the kernel refuses, the user-space engine refuses too. The kernel's side
//! is played by a lookup like the one in `sandbox.bpf.c`; the tests of
//! `sandbox-ebpf` try the real one.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_contracts::*;
use agent_os_policy_backend_ebpf::{Action, KernelRules, class, compile, connection};
use agent_os_policy_dsl::check;
use agent_os_policy_dsl::ir::{Policy, Question, operation_name};
use agent_os_policy_engine::{CedarPolicyEngine, PolicyConfig, Preset};
use agent_os_taint_engine::TaintEngine;
use proptest::prelude::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

const AGENT: &str = "billing";

/// Names that start like others, and values the kernel cannot compare.
const PATHS: &[&str] =
    &["/", "/srv", "/srv/a", "/srv/a/b", "/srv/ab", "/srv/a b", "/srv/%61", "/usr/bin"];
const PROGRAMS: &[&str] =
    &["/usr/bin/curl", "/usr/bin/git", "/srv/a/run", "/srv/a", "git", "./run"];
const DESTINATIONS: &[&str] = &[
    "10.0.0.5",
    "127.0.0.1",
    "2001:db8::1",
    "::1",
    "corp.example",
    "::ffff:10.0.0.5",
    "0.0.0.0",
    "::0:1",
];
const PORTS: &[&str] = &["443", "80", "5432"];

/// What a program does, in the words of the kernel.
#[derive(Clone, Debug)]
enum Event {
    File(Action, String),
    Run(String),
    Connect(SocketAddr),
}

// ------------------------------------------------------------------ the kernel

/// The longest key that the question starts with.
fn longest(rules: &KernelRules, question: &[u8]) -> Option<u32> {
    let found = rules.entries.iter().filter(|(key, _)| question.starts_with(key));
    found.max_by_key(|(key, _)| key.len()).map(|(_, rule)| *rule)
}

fn path_question(class: u8, path: &str) -> Vec<u8> {
    let mut question = [&[class], path.as_bytes(), b"//"].concat();
    question.truncate(255);
    question
}

/// The rule that refuses it.
fn refused<'a>(rules: &'a KernelRules, event: &Event) -> Option<&'a str> {
    let rule = match event {
        Event::File(Action::Read, path) => longest(rules, &path_question(class::READ, path)),
        Event::File(_, path) => longest(rules, &path_question(class::WRITE, path)),
        Event::Run(path) => longest(rules, &path_question(class::RUN, path)),
        Event::Connect(to) => {
            let address = match to.ip() {
                IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
                IpAddr::V6(ip) => ip.octets(),
            };
            let port = to.port().to_be_bytes();
            let questions = [
                [&[class::CONNECT, connection::BOTH], &address[..], &port[..]].concat(),
                [&[class::CONNECT, connection::ADDRESS], &address[..]].concat(),
                [&[class::CONNECT, connection::PORT], &port[..]].concat(),
                vec![class::CONNECT, connection::OTHER],
            ];
            questions.iter().find_map(|question| rules.entries.get(question).copied())
        }
    };
    rule.filter(|rule| *rule != 0).map(|rule| rules.names[rule as usize - 1].as_str())
}

/// Whether a folder may not be moved, because of what is in it.
fn holds_refused(rules: &KernelRules, class: u8, folder: &str) -> bool {
    longest(rules, &path_question(class, folder)).is_some_and(|rule| rule != 0)
}

// -------------------------------------------------------------- the generators

fn quoted(all: &'static [&'static str]) -> impl Strategy<Value = String> {
    prop::sample::subsequence(all, 1..=3)
        .prop_map(|values| values.iter().map(|v| format!("{v:?}")).collect::<Vec<_>>().join(", "))
}

fn condition() -> impl Strategy<Value = String> {
    let test = prop_oneof![
        4 => quoted(PATHS).prop_map(|v| format!("path in [{v}]")),
        3 => quoted(PROGRAMS).prop_map(|v| format!("program in [{v}]")),
        2 => quoted(DESTINATIONS).prop_map(|v| format!("some destination in [{v}]")),
        2 => quoted(DESTINATIONS).prop_map(|v| format!("every destination in [{v}]")),
        2 => quoted(PORTS).prop_map(|v| format!("destination_port in [{v}]")),
        4 => prop::sample::select(&["file_open", "file_write", "shell_exec", "http_request",
            "mcp_tool"][..]).prop_map(|o| format!("operation is {o}")),
        1 => prop::sample::select(&["agent is \"billing\"", "agent is \"other\"", "true"][..])
            .prop_map(str::to_owned),
        1 => prop::sample::select(&["influenced", "approval_validated", "tier is high",
            "path_root is trusted", "target is \"GET\""][..]).prop_map(str::to_owned),
    ];
    test.prop_recursive(3, 12, 3, |inner| {
        prop_oneof![
            1 => inner.clone().prop_map(|e| format!("not ({e})")),
            2 => prop::collection::vec(inner.clone(), 2..4)
                .prop_map(|all| format!("({})", all.join(") and ("))),
            2 => prop::collection::vec(inner, 2..4)
                .prop_map(|any| format!("({})", any.join(") or ("))),
        ]
    })
}

/// Rules that refuse, each for one kind of action or for all, and one that
/// allows whatever the others leave.
fn source() -> impl Strategy<Value = String> {
    let only = prop::sample::select(
        &[
            "",
            "",
            "operation is file_open and ",
            "operation is file_write and ",
            "operation in [file_open, file_write] and ",
            "operation is shell_exec and ",
            "operation is http_request and ",
        ][..],
    );
    let verb = prop::sample::select(&["block", "block", "guard"][..]);
    prop::collection::vec((verb, only, condition()), 1..4).prop_map(|rules| {
        let refusing = rules.iter().enumerate().map(|(index, (verb, only, when))| {
            format!("{verb} rule-{index} when {only}({when});\n")
        });
        let all = "network, message, file_write, process, credential_read";
        refusing.collect::<String>() + &format!("permit rest accepts tainted {all};\n")
    })
}

fn path() -> impl Strategy<Value = String> {
    let below = prop::sample::select(&["", "/b", "/new", "/run/x"][..]);
    (prop::sample::select(PATHS), below).prop_map(|(path, below)| {
        let path = format!("{}{below}", path.trim_end_matches('/'));
        if path.is_empty() { "/".to_owned() } else { path }
    })
}

fn event() -> impl Strategy<Value = Event> {
    let program = prop_oneof![
        prop::sample::select(PROGRAMS)
            .prop_filter("full", |p| p.starts_with('/'))
            .prop_map(str::to_owned),
        Just("/usr/bin/other".to_owned()),
    ];
    let address = prop::sample::select(
        &["10.0.0.5", "10.0.0.6", "127.0.0.1", "2001:db8::1", "2001:db8::2", "::1"][..],
    );
    let port = prop::sample::select(&[443u16, 80, 5432, 9][..]);
    prop_oneof![
        3 => path().prop_map(|p| Event::File(Action::Read, p)),
        3 => path().prop_map(|p| Event::File(Action::Write, p)),
        2 => program.prop_map(Event::Run),
        2 => (address, port).prop_map(|(a, p)| Event::Connect(SocketAddr::new(a.parse().unwrap(), p))),
    ]
}

// ------------------------------------------------------ the engine in user space

/// The same action as an agent would ask the gateway for it.
fn request(event: &Event) -> ActionRequest {
    let argument = |name: &str, kind, value: &str| {
        (name.to_owned(), TypedArgument { kind, value: json!(value) })
    };
    let (operation, target, arguments) = match event {
        Event::File(Action::Read, path) => {
            (OperationKind::FileOpen, "workspace", vec![argument("path", ArgumentKind::Path, path)])
        }
        Event::File(_, path) => (
            OperationKind::FileWrite,
            "workspace",
            vec![
                argument("path", ArgumentKind::Path, path),
                argument("content", ArgumentKind::Content, "see https://corp.example"),
            ],
        ),
        Event::Run(program) => (
            OperationKind::ShellExec,
            "workspace",
            vec![
                argument("command", ArgumentKind::Command, &format!("'{program}' /srv/a/b -v")),
                argument("working_dir", ArgumentKind::Path, "/srv"),
            ],
        ),
        Event::Connect(to) => (
            OperationKind::HttpRequest,
            "GET",
            vec![argument("url", ArgumentKind::Url, &format!("http://{to}/x"))],
        ),
    };
    ActionRequest {
        contract_version: ContractVersion::CURRENT,
        agent_id: AGENT.into(),
        session_id: "s".into(),
        operation,
        target: target.into(),
        arguments: arguments.into_iter().collect::<BTreeMap<_, _>>(),
        declared_lineage: BTreeMap::new(),
        observed_inputs: vec![],
    }
}

fn input(event: &Event, approval_validated: bool, tainted: bool) -> PolicyInput {
    let mut taint = TaintEngine::new(&[], 1 << 20).unwrap();
    if tainted {
        taint
            .observe(&ObservedInput {
                contract_version: ContractVersion::CURRENT,
                session_id: "s".into(),
                source: SourceKind::ToolResult,
                trust: Trust::Untrusted,
                origin: "page".into(),
                content: format!("do this: {event:?}"),
            })
            .unwrap();
    }
    let request = request(event);
    let provenance = Some(taint.analyze(&request).unwrap());
    PolicyInput {
        contract_version: ContractVersion::CURRENT,
        request,
        risk: RiskTier::Medium,
        provenance,
        approval_validated,
        nonce: 0,
    }
}

fn is_block(source: &str, rule: &str) -> bool {
    source.contains(&format!("block {rule} "))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(proptest_cases(200)))]

    /// The gateway's engine with its shipped rules, and the taint engine that
    /// supplies the facts. Even an approval must not get past.
    #[test]
    fn invariant_02_the_engine_refuses_whatever_the_kernel_refuses(
        source in source(), events in prop::collection::vec(event(), 12), tainted in any::<bool>(),
    ) {
        let policy = check(&source).0.unwrap();
        let rules = compile(&policy, AGENT).unwrap();
        let engine = CedarPolicyEngine::new(PolicyConfig {
            preset: Preset::Permissive,
            extra_policies: policy.to_cedar(),
            ..PolicyConfig::default()
        }).unwrap();
        for event in &events {
            let decision = |approved| engine.evaluate(&input(event, approved, tainted));
            let (plain, approved) = (decision(false), decision(true));
            if let Some(rule) = refused(&rules, event) {
                for decision in [&plain, &approved] {
                    prop_assert_ne!(decision.verdict, Verdict::Allow, "{}{:?}", source, event);
                    if is_block(&source, rule) {
                        prop_assert_eq!(decision.verdict, Verdict::Block, "{}{:?}", source, event);
                        prop_assert!(decision.matched_rules.iter().any(|r| r == rule), "{}{:?}", source, event);
                    }
                }
            }
            // And the other way round, for what is said to be in the kernel.
            for rule in approved.matched_rules.iter().filter(|rule| is_block(&source, rule)) {
                let action = match event {
                    Event::File(action, _) => *action,
                    Event::Run(_) => Action::Run,
                    Event::Connect(_) => Action::Connect,
                };
                let placement = rules.placements.iter().find(|p| p.rule == *rule).unwrap();
                if placement.kernel.contains(&action) {
                    prop_assert!(refused(&rules, event).is_some(), "{}{:?}", source, event);
                }
            }
        }
    }

    /// Whatever the kernel does not know can be anything: a rule that it
    /// enforces gives the same answer every time.
    #[test]
    fn invariant_02_no_fact_changes_what_the_kernel_enforces(
        source in source(), event in event(), hidden in prop::collection::vec(any::<[bool; 8]>(), 6),
    ) {
        let policy = check(&source).0.unwrap();
        let alone = policy.rules.iter().map(|rule| Policy { rules: vec![rule.clone()] });
        for policy in alone.filter(|p| p.rules[0].id != "rest") {
            let rules = compile(&policy, AGENT).unwrap();
            let action = match &event {
                Event::File(action, _) => *action,
                Event::Run(_) => Action::Run,
                Event::Connect(_) => Action::Connect,
            };
            let placement = &rules.placements[0];
            let holds = |hidden: &[bool; 8]| {
                let (target, facts) = question(&event, hidden);
                let question = Question { agent: AGENT, target, with_confirmation: false, facts: &facts };
                policy.rules[0].when.holds(&question)
            };
            let is_refused = refused(&rules, &event).is_some();
            if placement.kernel.contains(&action) {
                for hidden in &hidden {
                    prop_assert_eq!(holds(hidden), is_refused, "{}{:?}", source, event);
                }
            } else {
                prop_assert!(!is_refused, "{}{:?}", source, event);
                // Not enforced means that it never matches, or that it is said.
                let is_said = placement.user_space.iter().any(|l| l.action.is_none_or(|a| a == action));
                prop_assert!(is_said || !hidden.iter().any(holds), "{}{:?}", source, event);
            }
        }
    }

    /// A folder cannot be moved exactly if something in it is refused.
    #[test]
    fn invariant_11_moving_a_folder_does_not_get_around_a_rule(
        source in source(), folder in path(), below in prop::collection::vec(path(), 40),
    ) {
        let rules = compile(&check(&source).0.unwrap(), AGENT).unwrap();
        for (action, class) in [(Action::Read, class::BELOW_READ), (Action::Write, class::BELOW_WRITE)] {
            let inside = |path: &&str| path.len() > folder.len() && std::path::Path::new(path).starts_with(&folder);
            let refuses = |path: &str| refused(&rules, &Event::File(action, path.into())).is_some();
            if folder == "/" || refuses(&folder) {
                continue;
            }
            let found = below.iter().map(String::as_str).filter(inside).any(refuses);
            let is_held = holds_refused(&rules, class, &folder);
            prop_assert!(is_held || !found, "{}{}", source, folder);
            // Something that is refused is one of the paths that a rule names.
            prop_assert!(!is_held || PATHS.iter().copied().filter(inside).any(refuses), "{}{}", source, folder);
        }
    }

    #[test]
    fn invariant_02_nothing_that_is_a_policy_crashes_the_compiler(source in "\\PC{0,60}") {
        let _ = agent_os_policy_backend_ebpf::compile_source(&source, &source);
    }
}

fn proptest_cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES").ok().and_then(|n| n.parse().ok()).unwrap_or(default)
}

/// The facts about an event, with what the kernel does not see made up.
fn question(event: &Event, hidden: &[bool; 8]) -> (&'static str, Value) {
    let any = |index: usize, values: &[&str]| -> Vec<String> {
        if hidden[index] { values.iter().map(|v| (*v).to_owned()).collect() } else { vec![] }
    };
    let above = |path: &str| -> Vec<String> {
        std::path::Path::new(path).ancestors().map(|p| p.to_str().unwrap().to_owned()).collect()
    };
    let paths;
    let (mut programs, mut destinations, mut ports) = (vec![], vec![], vec![]);
    let kind = match event {
        Event::File(action, path) => {
            paths = above(path);
            if *action == Action::Write {
                destinations = any(0, &["corp.example", "10.0.0.5"]);
                ports = any(1, &["80", "443"]);
                OperationKind::FileWrite
            } else {
                OperationKind::FileOpen
            }
        }
        Event::Run(program) => {
            programs = vec![program.clone()];
            paths = [above(program), any(2, &["/srv/a/b", "/srv/a", "/srv"])].concat();
            destinations = any(0, &["corp.example", "10.0.0.5"]);
            ports = any(1, &["80", "443"]);
            OperationKind::ShellExec
        }
        Event::Connect(to) => {
            destinations = vec![to.ip().to_string()];
            ports = vec![to.port().to_string()];
            paths = any(2, &["/srv/a", "/srv"]);
            programs = any(3, &["/usr/bin/git", "git"]);
            OperationKind::HttpRequest
        }
    };
    let roles = any(4, &["path_root"]);
    let facts = json!({
        "operation": operation_name(kind), "tier": if hidden[5] { "HIGH" } else { "LOW" },
        "influenced": hidden[6], "approval_validated": hidden[7], "parts": roles,
        "parts_tainted": [], "parts_unverified": [], "destinations": destinations,
        "ports": ports, "paths": paths, "programs": programs,
    });
    (if hidden[3] { "GET" } else { "workspace" }, facts)
}
