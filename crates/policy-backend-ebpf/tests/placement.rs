//! Which rules go to the kernel, and what is said about the others.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_policy_backend_ebpf::{Action, KernelRules, MAX_ENTRIES, class, compile_source};

fn compile(source: &str) -> KernelRules {
    compile_source(source, "billing").unwrap()
}

/// The actions the kernel enforces the first rule for, and what is said of the
/// rest.
fn placed(when: &str) -> (Vec<Action>, String) {
    let placement = compile(&format!("block x when {when};")).placements.remove(0);
    let left = placement
        .user_space
        .iter()
        .map(|left| format!("{} {}", left.action.map_or("all", Action::name), left.reason));
    (placement.kernel, left.collect::<Vec<_>>().join("\n"))
}

#[test]
fn a_rule_is_enforced_where_its_answer_is_certain() {
    use Action::*;
    for (when, kernel, said) in [
        ("operation is file_open and path in [\"/srv/secrets\"]", vec![Read], ""),
        ("operation in [file_open, file_write] and not path is \"/srv\"", vec![Read, Write], ""),
        ("operation is shell_exec and not program in [\"/usr/bin/git\"]", vec![Run], ""),
        ("operation is shell_exec", vec![Run], ""),
        ("operation is http_request and destination_port is \"25\"", vec![Connect], ""),
        ("reaches network", vec![Run, Connect], ""),
        ("true", Action::ALL.to_vec(), ""),
        // For the other actions, the engine sees more than the kernel.
        ("path is \"/srv/secrets\"", vec![Read, Write], "run the kernel does not know the other"),
        (
            "operation is file_write or influenced",
            vec![Write],
            "read the kernel does not know `infl",
        ),
        // Said once, although it stands there twice.
        ("operation is file_open and (influenced or not influenced)", vec![Read], ""),
        ("agent is \"billing\" and operation is file_write", vec![Write], ""),
        ("agent is \"other\" and operation is file_write", vec![], "of this agent"),
        ("operation is mcp_tool", vec![], "all nothing that it matches happens inside"),
        ("tier is low and tier is high", vec![], "all it never matches"),
        (
            "operation is file_write and tier is high",
            vec![],
            "write the kernel does not know the risk",
        ),
        ("operation is file_open and target is \"/srv\"", vec![], "the `target`"),
        ("operation is file_open and path_root is tainted", vec![], "came from"),
    ] {
        let (enforced, reasons) = placed(when);
        assert_eq!(enforced, kernel, "{when}\n{reasons}");
        assert!(
            reasons.contains(said) && reasons.is_empty() == said.is_empty(),
            "{when}\n{reasons}"
        );
    }
}

/// Another name for the same thing must not make a rule look exact.
#[test]
fn invariant_02_a_rule_with_a_name_the_kernel_cannot_compare_is_left_alone() {
    let connect = "operation is http_request and";
    for (when, said) in [
        (format!("{connect} some destination in [\"evil.example\"]"), "is a name"),
        (
            format!("{connect} not every destination in [\"10.0.0.5\", \"corp.example\"]"),
            "is a name",
        ),
        (
            format!("{connect} some destination in [\"::ffff:10.0.0.5\"]"),
            "is 10.0.0.5 for the kernel",
        ),
        (format!("{connect} some destination in [\"::0:1\"]"), "is ::1 for the kernel"),
        (format!("{connect} some destination in [\"0.0.0.0\"]"), "the loopback address"),
        (format!("{connect} some destination in [\"::\"]"), "the loopback address"),
        (
            "operation is shell_exec and program in [\"/usr/bin/curl\", \"curl\"]".into(),
            "\"curl\" is not",
        ),
        ("operation is shell_exec and not program is \"./run\"".into(), "\"./run\" is not"),
        (format!("operation is file_open and path is \"/{}\"", "x".repeat(252)), "longer than 252"),
    ] {
        let (kernel, reasons) = placed(&when);
        assert!(kernel.is_empty() && reasons.contains(said), "{when}\n{reasons}");
        assert!(compile(&format!("block x when {when};")).entries.is_empty(), "{when}");
    }
    let (kernel, _) =
        placed(&format!("operation is file_open and path is \"/{}\"", "x".repeat(251)));
    assert_eq!(kernel, [Action::Read]);
}

#[test]
fn invariant_02_what_lets_actions_go_ahead_never_reaches_the_kernel() {
    let all = "network, message, file_write, process, credential_read";
    let rules = compile(&format!(
        "allow a accepts tainted {all} when path is \"/srv\"; confirm b; permit c accepts tainted {all};"
    ));
    assert!(rules.entries.is_empty() && rules.names.is_empty() && rules.paths.is_empty());
    assert_eq!(rules.classes(), class::LOADED);
    for placement in &rules.placements {
        assert!(placement.kernel.is_empty());
        assert!(placement.user_space[0].reason.contains("the kernel only refuses"));
    }
}

#[test]
fn the_first_rule_is_the_one_that_is_named() {
    let rules = compile(
        "block one when operation is file_open and path is \"/srv/a\";
         guard two when operation is file_open and path is \"/srv\";
         block three when operation is file_open and path is \"/srv/a/b\";",
    );
    assert_eq!(rules.names, ["one", "two", "three"]);
    let at = |key: &str| rules.entries[[b"\x01", key.as_bytes()].concat().as_slice()];
    assert_eq!([at("/"), at("/srv/"), at("/srv/a/"), at("/srv/a/b/")], [0, 2, 1, 1]);
    assert_eq!(rules.paths.iter().collect::<Vec<_>>(), ["/srv", "/srv/a", "/srv/a/b"]);
}

/// A policy that is cut short would protect less than it says.
#[test]
fn invariant_02_too_many_rules_are_refused_as_a_whole() {
    let list = |count: usize, one: &dyn Fn(usize) -> String| {
        (0..count).map(|n| format!("{:?}", one(n))).collect::<Vec<_>>().join(", ")
    };
    let paths = |rules: usize| -> String {
        let rule = |rule: usize| {
            let paths = list(900, &|n| format!("/srv/{rule}/{n}"));
            format!("block r{rule} when operation is file_open and path in [{paths}];")
        };
        (0..rules).map(rule).collect()
    };
    let rules = compile(&paths(4));
    assert!(rules.entries.len() > 3600 && rules.entries.len() <= MAX_ENTRIES);
    assert!(compile_source(&paths(5), "a").unwrap_err().contains("room for 4096"));
    // Every address with every port.
    let addresses = list(100, &|n| format!("10.0.0.{n}"));
    let ports = list(100, &|n| (n + 1).to_string());
    let source = format!(
        "block x when operation is http_request and some destination in [{addresses}] \
         and destination_port in [{ports}];"
    );
    assert!(compile_source(&source, "a").unwrap_err().contains("fewer"));
    assert!(compile_source("block x when", "a").unwrap_err().starts_with("1:13: expected"));
}
