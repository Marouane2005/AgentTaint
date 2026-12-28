//! Compiled policies decide like the interpreter, and like Cedar policies
//! written by hand.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_contracts::POLICY_SCHEMA;
use agent_os_policy_dsl::ir::Question;
use agent_os_policy_dsl::syntax::{Expr, Item, Rule, Verb, Word, parse};
use agent_os_policy_dsl::{check, migrate};
use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityUid, PolicyId, PolicySet, Request, Schema,
    ValidationMode, Validator,
};
use proptest::prelude::*;
use serde_json::{Value, json};
use std::str::FromStr;
use std::sync::LazyLock;

static SCHEMA: LazyLock<Schema> =
    LazyLock::new(|| Schema::from_cedarschema_str(POLICY_SCHEMA).unwrap().0);

/// Loads Cedar the way the policy engine does.
fn load(cedar: &str) -> PolicySet {
    let parsed = PolicySet::from_str(cedar).unwrap_or_else(|e| panic!("{e:?}\n{cedar}"));
    let mut set = PolicySet::new();
    for policy in parsed.policies() {
        let id = PolicyId::new(policy.annotation("id").unwrap());
        set.add(policy.new_id(id)).unwrap();
    }
    let checked = Validator::new(SCHEMA.clone()).validate(&set, ValidationMode::Strict);
    assert!(checked.validation_passed(), "{checked}\n{cedar}");
    set
}

fn ask(set: &PolicySet, question: &Question) -> (bool, Vec<String>) {
    let entity = |kind: &str, id: &str| EntityUid::from_str(&format!("{kind}::{id:?}")).unwrap();
    let action = if question.with_confirmation { "execute_with_confirmation" } else { "execute" };
    let action = entity("Action", action);
    let context = Context::from_json_value(question.facts.clone(), Some((&SCHEMA, &action)));
    let (agent, target) = (entity("Agent", question.agent), entity("Operation", question.target));
    let request = Request::new(agent, action, target, context.unwrap(), Some(&SCHEMA)).unwrap();
    let answer = Authorizer::new().is_authorized(&request, set, &Entities::empty());
    assert_eq!(answer.diagnostics().errors().count(), 0);
    let mut rules: Vec<_> = answer.diagnostics().reason().map(ToString::to_string).collect();
    rules.sort();
    (answer.decision() == Decision::Allow, rules)
}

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

type Case = (&'static str, &'static str, bool, Value);

fn case() -> impl Strategy<Value = Case> {
    let some = |all: &'static [&str]| prop::sample::subsequence(all, 0..=all.len());
    (
        (prop::sample::select(&NAMES[..]), prop::sample::select(&NAMES[..]), any::<bool>()),
        prop::sample::select(&["LOW", "MEDIUM", "HIGH"][..]),
        prop::sample::select(&OPERATIONS[..]),
        (some(&ROLES), some(&ROLES), some(&ROLES), some(&HOSTS)),
        any::<[bool; 15]>(),
    )
        .prop_map(|((agent, target, confirm), tier, operation, sets, flags)| {
            let mut facts = json!({
                "tier": tier, "operation": operation, "parts": sets.0,
                "parts_tainted": sets.1, "parts_unverified": sets.2, "destinations": sets.3,
            });
            for (name, value) in FLAGS.iter().zip(flags) {
                facts[*name] = json!(value);
            }
            (agent, target, confirm, facts)
        })
}

fn question(case: &Case) -> Question {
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

fn expr() -> impl Strategy<Value = Expr> {
    let states = &["present", "trusted", "tainted", "unverified"];
    let test = prop_oneof![
        3 => prop::sample::select(&FLAGS[..]).prop_map(|name| Expr::Name(word(name))),
        1 => any::<bool>().prop_map(|value| Expr::Name(word(&value.to_string()))),
        1 => is("tier", words(&["low", "medium", "high"], false)),
        1 => is("operation", words(&OPERATIONS, false)),
        1 => is("agent", words(&NAMES, true)),
        1 => is("target", words(&NAMES, true)),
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
fn policy() -> impl Strategy<Value = String> {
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

proptest! {
    #[test]
    fn cedar_decides_like_the_interpreter(source in policy(), cases in prop::collection::vec(case(), 12)) {
        let (policy, found) = check(&source);
        let policy = policy.unwrap_or_else(|| panic!("{found:?}\n{source}"));
        let set = load(&policy.to_cedar());
        let small = policy.optimized();
        let small_set = load(&small.to_cedar());
        prop_assert!(small.to_cedar().len() <= policy.to_cedar().len(), "{}", source);
        prop_assert_eq!(&small.optimized(), &small);
        for case in &cases {
            // Also what no gateway asks: a tier without a name, no destinations.
            for (fact, odd) in [("tier", json!("other")), ("destinations", json!([]))] {
                let mut odd_case = case.clone();
                odd_case.3[fact] = odd;
                prop_assert_eq!(policy.ask(&question(&odd_case)), small.ask(&question(&odd_case)));
            }
            prop_assert_eq!(ask(&set, &question(case)), ask(&small_set, &question(case)));
            let (allowed, mut rules) = policy.ask(&question(case));
            rules.sort_unstable();
            let rules: Vec<_> = rules.into_iter().map(str::to_owned).collect();
            prop_assert_eq!((allowed, rules), ask(&set, &question(case)), "{}\n{:?}", source, case);
        }
        // What is printed reads the same again.
        let printed: String = parse(&source).0.iter().map(ToString::to_string).collect();
        prop_assert_eq!(printed, source);
    }

    /// A rule without `accepts` never lets an action pass that nobody approved
    /// and that untrusted input influenced.
    #[test]
    fn invariant_03_a_rule_that_accepts_nothing_lets_nothing_tainted_through(
        when in expr(), cases in prop::collection::vec(case(), 40),
    ) {
        let (policy, _) = check(&format!("allow x when {when};"));
        for (agent, target, _, facts) in cases.iter().filter(|_| policy.is_some()) {
            let mut facts = facts.clone();
            facts["influenced"] = json!(true);
            facts["approval_validated"] = json!(false);
            let asked = (*agent, *target, false, facts);
            prop_assert!(!policy.as_ref().unwrap().ask(&question(&asked)).0, "{}", when);
        }
    }

    #[test]
    fn invariant_02_no_source_crashes_the_compiler(source in "\\PC{0,80}|([a-z]{1,8}|[ ;=()\\[\\],\"]|and|or|not|let|block|allow|when|is|in){0,40}") {
        let _ = check(&source);
        let _ = migrate(&source);
    }
}

/// The language on the left, Cedar by hand on the right.
const PAIRS: &[(&str, &str)] = &[
    (
        "block r when recipient is tainted and tier is high;",
        r#"@id("r") forbid (principal, action, resource)
           when { context.parts_tainted.contains("recipient") && context.tier == "HIGH" };"#,
    ),
    (
        "allow r when registrable_domain is trusted and not influenced;",
        r#"@id("r") permit (principal, action == Action::"execute", resource)
           when { context.parts.contains("registrable_domain") }
           unless { context.parts_unverified.contains("registrable_domain") || context.influenced };"#,
    ),
    (
        "guard r when (agent is \"a\" or target in [\"a\", \"c\"]) and not approval_validated;",
        r#"@id("r") forbid (principal, action == Action::"execute", resource)
           when { principal == Agent::"a" || resource == Operation::"a" || resource == Operation::"c" }
           unless { context.approval_validated };"#,
    ),
    (
        "confirm r when every destination in [\"corp.example\", \"x@y.example\"];",
        r#"@id("r") permit (principal, action == Action::"execute_with_confirmation", resource)
           when { context.destinations.containsAny(["corp.example", "x@y.example"]) &&
                  !context.destinations.contains("evil.example") };"#,
    ),
    (
        "let sends = reaches message; permit r accepts tainted message, network, file_write, \
         process, credential_read when sends or some destination in [\"EVIL.example\"];",
        r#"@id("r") permit (principal, action, resource)
           when { context.operation == "mcp_tool" || context.operation == "ipc_send" ||
                  context.destinations.contains("evil.example") };"#,
    ),
];

proptest! {
    #[test]
    fn policies_decide_like_cedar_written_by_hand(cases in prop::collection::vec(case(), 5)) {
        static SETS: LazyLock<Vec<(PolicySet, PolicySet)>> = LazyLock::new(|| {
            let compiled = |source| load(&agent_os_policy_dsl::compile(source).unwrap());
            PAIRS.iter().map(|(source, cedar)| (compiled(source), load(cedar))).collect()
        });
        for ((ours, theirs), (source, _)) in SETS.iter().zip(PAIRS) {
            for case in &cases {
                prop_assert_eq!(ask(ours, &question(case)), ask(theirs, &question(case)), "{}", source);
            }
        }
    }
}
