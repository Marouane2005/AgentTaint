//! Compiled policies decide like the interpreter, and like Cedar policies
//! written by hand.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_contracts::POLICY_SCHEMA;
use agent_os_policy_dsl::ir::Question;
use agent_os_policy_dsl::syntax::parse;
use agent_os_policy_dsl::{check, migrate};
use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityUid, PolicyId, PolicySet, Request, Schema,
    ValidationMode, Validator,
};
use proptest::prelude::*;
use serde_json::json;
use std::str::FromStr;
use std::sync::LazyLock;

mod generate;
use generate::{case, expr, policy, question};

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
