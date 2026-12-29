//! Random policies and questions, for every backend.

use agent_os_policy_dsl::ir::Question;
use agent_os_policy_dsl::syntax::{Expr, Item, Rule, Verb, Word};
use proptest::prelude::*;
use serde_json::{Value, json};

const FLAGS: [&str; 15] = [
    "taint_available",
    "denylisted",
    "blocked_destination",
    "internal_destination",
    "approval_validated",
    "critical_tainted",
    "critical_unverified",
    "influenced",
    "authority_trusted",
    "session_untrusted_seen",
    "sandboxed",
    "cfg_allow_trusted_authority",
    "cfg_confirm_high_influence",
    "cfg_confirm_medium_influence",
    "cfg_block_unknown",
];
const ROLES: [&str; 3] = ["registrable_domain", "recipient", "text"];
const OPERATIONS: [&str; 3] = ["mcp_tool", "http_request", "ipc_send"];
const NAMES: [&str; 3] = ["a", "b \"quoted\" \\ é", "c"];
const HOSTS: [&str; 3] = ["corp.example", "evil.example", "x@y.example"];

const PORTS: [&str; 2] = ["443", "5432"];
const PATHS: [&str; 4] = ["/", "/srv", "/srv/a", "/usr/bin/curl"];
const PROGRAMS: [&str; 3] = ["curl", "/usr/bin/curl", "/srv/a"];

pub type Case = (&'static str, &'static str, bool, Value);

pub fn case() -> impl Strategy<Value = Case> {
    let some = |all: &'static [&str]| prop::sample::subsequence(all, 0..=all.len());
    (
        (prop::sample::select(&NAMES[..]), prop::sample::select(&NAMES[..]), any::<bool>()),
        prop::sample::select(&["LOW", "MEDIUM", "HIGH"][..]),
        prop::sample::select(&OPERATIONS[..]),
        (some(&ROLES), some(&ROLES), some(&ROLES), some(&HOSTS)),
        (some(&PORTS), some(&PATHS), some(&PROGRAMS)),
        any::<[bool; 15]>(),
    )
        .prop_map(|((agent, target, confirm), tier, operation, sets, lists, flags)| {
            let mut facts = json!({
                "tier": tier, "operation": operation, "parts": sets.0,
                "parts_tainted": sets.1, "parts_unverified": sets.2, "destinations": sets.3,
                "ports": lists.0, "paths": lists.1, "programs": lists.2,
            });
            for (name, value) in FLAGS.iter().zip(flags) {
                facts[*name] = json!(value);
            }
            (agent, target, confirm, facts)
        })
}

pub fn question(case: &Case) -> Question {
    Question { agent: case.0, target: case.1, with_confirmation: case.2, facts: &case.3 }
}

fn word(text: &str) -> Word {
    Word { text: text.to_owned(), quoted: false, at: 0..0 }
}

fn words(all: &'static [&'static str], quoted: bool) -> impl Strategy<Value = Vec<Word>> {
    let word = move |text: &&str| Word { quoted, ..word(text) };
    prop::sample::subsequence(all, 1..=all.len()).prop_map(move |w| w.iter().map(word).collect())
}

fn is(
    subject: &'static str,
    values: impl Strategy<Value = Vec<Word>>,
) -> impl Strategy<Value = Expr> {
    values.prop_map(move |values| Expr::Is { subject: word(subject), values })
}

pub fn expr() -> impl Strategy<Value = Expr> {
    let states = &["present", "trusted", "tainted", "unverified"];
    let test = prop_oneof![
        3 => prop::sample::select(&FLAGS[..]).prop_map(|name| Expr::Name(word(name))),
        1 => any::<bool>().prop_map(|value| Expr::Name(word(&value.to_string()))),
        1 => is("tier", words(&["low", "medium", "high"], false)),
        1 => is("operation", words(&OPERATIONS, false)),
        1 => is("agent", words(&NAMES, true)),
        1 => is("target", words(&NAMES, true)),
        1 => is("destination_port", words(&PORTS, true)),
        1 => is("path", words(&PATHS, true)),
        1 => is("program", words(&PROGRAMS, true)),
        2 => prop::sample::select(&ROLES[..]).prop_flat_map(move |role| is(role, words(states, false))),
        1 => (any::<bool>(), words(&HOSTS, true))
            .prop_map(|(every, values)| Expr::Destinations { every, values }),
        1 => prop::sample::select(&["network", "message", "process"][..])
            .prop_map(|sink| Expr::Reaches(word(sink))),
    ];
    test.prop_recursive(4, 24, 4, |inner| {
        prop_oneof![
            inner.clone().prop_map(|e| Expr::Not(Box::new(e))),
            prop::collection::vec(inner.clone(), 2..4).prop_map(Expr::All),
            prop::collection::vec(inner, 2..4).prop_map(Expr::Any),
        ]
    })
}

/// A policy with three rules, the last of which uses the named condition.
pub fn policy() -> impl Strategy<Value = String> {
    let verb = || prop::sample::select(Verb::ALL.map(|(_, verb)| verb).to_vec());
    let rules = prop::collection::vec((verb(), expr()), 3);
    (expr(), rules).prop_map(|(named, rules)| {
        let mut items = vec![Item::Let { name: word("named"), is: named }];
        for (index, (verb, when)) in rules.into_iter().enumerate() {
            let when =
                if index < 2 { when } else { Expr::Any(vec![Expr::Name(word("named")), when]) };
            let sinks = ["network", "message", "file_write", "process", "credential_read"];
            let accepts = sinks.map(word).to_vec();
            let name = word(&format!("rule-{index}"));
            items.push(Item::Rule(Rule { verb, name, accepts, when: Some(when) }));
        }
        items.iter().map(ToString::to_string).collect()
    })
}
