//! Tries to get more out of a capability than it grants.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_capabilities::{
    Budgets, CapabilityError, CapabilityLedger, Chain, Step, delegate, ids, issue, revoke,
};
use agent_os_contracts::*;
use ed25519_dalek::SigningKey;
use proptest::prelude::*;
use serde_json::json;

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn claims(id: &str, agent: &str, parents: &[&str]) -> CapabilityClaims {
    CapabilityClaims {
        contract_version: ContractVersion::CURRENT,
        issuer: "operator".into(),
        subject_agent: agent.into(),
        session_id: "s".into(),
        operations: vec![OperationKind::McpTool, OperationKind::HttpRequest],
        resources: ["email.*", "https://api.corp.example/v1/*"]
            .map(|r| ResourceScope(r.into()))
            .into(),
        budget: CapabilityBudget { max_calls: 5, max_children: 2, ..Default::default() },
        expires_at_ms: 1000,
        revocation_id: id.into(),
        parents: parents.iter().map(|p| (*p).to_owned()).collect(),
    }
}

fn root() -> Chain {
    issue(claims("root", "lead", &[]), &key()).unwrap()
}

fn action(agent: &str, operation: OperationKind, target: &str) -> ActionRequest {
    let (name, kind) = match operation {
        OperationKind::HttpRequest => ("url", ArgumentKind::Url),
        _ => ("path", ArgumentKind::Path),
    };
    ActionRequest {
        contract_version: ContractVersion::CURRENT,
        agent_id: agent.into(),
        session_id: "s".into(),
        operation,
        target: target.into(),
        arguments: [(name.to_owned(), TypedArgument { kind, value: json!(target) })].into(),
        declared_lineage: Default::default(),
        observed_inputs: Vec::new(),
    }
}

fn mail(agent: &str) -> ActionRequest {
    action(agent, OperationKind::McpTool, "email.send")
}

fn ledger() -> CapabilityLedger {
    CapabilityLedger::new(key().verifying_key())
}

#[test]
fn invariant_09_only_what_is_granted_is_allowed() {
    let (ledger, chain) = (ledger(), root());
    let check = |request: ActionRequest| ledger.check(&chain, &request, 0);
    assert_eq!(check(mail("lead")), Ok(()));
    let get = |url: &str| check(action("lead", OperationKind::HttpRequest, url));
    assert_eq!(get("https://api.corp.example/v1/users?x=1"), Ok(()));
    assert_eq!(get("HTTPS://API.corp.example:443/v1/users"), Ok(()));

    for url in [
        "https://api.corp.example/v2/users",
        "https://api.corp.example/v1/../admin",
        "https://api.corp.example/v1/%2e%2e/admin",
        "https://api.corp.example/v1/..%2fadmin",
        "https://api.corp.example/v1/%252e%252e/admin",
        "https://api.corp.example/v1//admin",
        "https://api.corp.example/v1/..;/admin",
        "https://api.corp.example/v1/..;a=b/admin",
        "https://api.corp.example.evil.example/v1/users",
        "https://user@api.corp.example/v1/users",
        "http://api.corp.example/v1/users",
        "not an address",
    ] {
        assert_eq!(get(url), Err(CapabilityError::NotGranted), "{url}");
    }
    for refused in [
        action("lead", OperationKind::McpTool, "shell.execute"),
        action("lead", OperationKind::McpTool, "email.*"),
        action("lead", OperationKind::FileOpen, "email.send"),
    ] {
        assert_eq!(check(refused), Err(CapabilityError::NotGranted));
    }
    assert_eq!(check(mail("other")), Err(CapabilityError::WrongHolder));
    let mut elsewhere = mail("lead");
    elsewhere.session_id = "t".into();
    assert_eq!(check(elsewhere), Err(CapabilityError::WrongHolder));
    assert_eq!(ledger.check(&chain, &mail("lead"), 1000), Err(CapabilityError::Expired));
    assert_eq!(ledger.check(&[], &mail("lead"), 0), Err(CapabilityError::Missing));
}

#[test]
fn invariant_10_tokens_cannot_be_forged_or_rearranged() {
    let ledger = ledger();
    let child = delegate(&root(), claims("child", "helper", &["root"]), &key()).unwrap();
    assert_eq!(ledger.check(&child, &mail("helper"), 0), Ok(()));

    let mut widened = child.clone();
    widened[1].claims.budget.max_calls = 4;
    let mut foreign = root();
    foreign[0].signature = issue(claims("root", "lead", &[]), &SigningKey::from_bytes(&[8; 32]))
        .unwrap()[0]
        .signature
        .clone();
    let orphan = vec![child[1].clone()];
    let reversed = vec![child[1].clone(), child[0].clone()];
    let doubled = [root(), child.clone()].concat();
    for chain in [widened, foreign, orphan, reversed, doubled] {
        let agent = chain.last().unwrap().claims.subject_agent.clone();
        let result = ledger.check(&chain, &mail(&agent), 0);
        assert!(
            matches!(result, Err(CapabilityError::Invalid | CapabilityError::Escalation(_))),
            "{result:?}"
        );
    }
    // Issued as a root, but claiming to come from somewhere.
    assert!(issue(claims("x", "lead", &["root"]), &key()).is_err());
    assert!(issue(claims("../x", "lead", &[]), &key()).is_err());
}

#[test]
fn invariant_10_revoking_a_capability_revokes_what_came_from_it() {
    let mut ledger = ledger();
    let child = delegate(&root(), claims("child", "helper", &["root"]), &key()).unwrap();
    assert!(!ledger.revoke("root", &revoke("child", &key()).unwrap()));
    assert!(!ledger.revoke("root", &revoke("root", &SigningKey::from_bytes(&[8; 32])).unwrap()));
    assert_eq!(ledger.check(&child, &mail("helper"), 0), Ok(()));

    assert!(ledger.revoke("child", &revoke("child", &key()).unwrap()));
    assert_eq!(ledger.check(&child, &mail("helper"), 0), Err(CapabilityError::Revoked));
    assert_eq!(ledger.check(&root(), &mail("lead"), 0), Ok(()));
    let sibling = delegate(&root(), claims("sibling", "helper", &["root"]), &key()).unwrap();
    assert!(ledger.revoke("root", &revoke("root", &key()).unwrap()));
    for (chain, agent) in [(root(), "lead"), (sibling, "helper")] {
        assert_eq!(ledger.check(&chain, &mail(agent), 0), Err(CapabilityError::Revoked));
    }
}

#[test]
fn invariant_13_a_whole_tree_shares_its_budget() {
    let mut ledger = ledger();
    let child = |id: &str| delegate(&root(), claims(id, "helper", &["root"]), &key()).unwrap();
    // Each may make 5 calls, and all of them together no more than 5.
    for id in ["a", "b", "a", "b", "a"] {
        assert_eq!(ledger.check(&child(id), &mail("helper"), 0), Ok(()));
        ledger.record(&ids(&child(id)));
    }
    assert_eq!(ledger.check(&child("a"), &mail("helper"), 0), Err(CapabilityError::Exhausted));
    assert_eq!(ledger.check(&root(), &mail("lead"), 0), Err(CapabilityError::Exhausted));
}

#[test]
fn invariant_13_only_so_many_agents_can_be_spawned() {
    let mut ledger = ledger();
    let child = |id: &str| delegate(&root(), claims(id, "helper", &["root"]), &key()).unwrap();
    for id in ["a", "b"] {
        ledger.record(&ids(&child(id)));
    }
    assert_eq!(ledger.check(&child("a"), &mail("helper"), 0), Ok(()));
    assert_eq!(ledger.check(&child("c"), &mail("helper"), 0), Err(CapabilityError::Exhausted));
    // A line of delegation ends as well.
    let mut chain = root();
    let mut names = vec!["root".to_owned()];
    let longest = (0..40).find(|n| {
        let parents: Vec<&str> = names.iter().map(String::as_str).collect();
        match delegate(&chain, claims(&format!("n{n}"), "helper", &parents), &key()) {
            Ok(longer) => chain = longer,
            Err(_) => return true,
        }
        names.push(format!("n{n}"));
        false
    });
    assert_eq!(longest, Some(15));
}

fn bytes(network_bytes: u64) -> Usage {
    Usage { network_bytes, ..Usage::default() }
}

/// A lead with limits, and two helpers it started.
fn family(limits: [u64; 3]) -> [Chain; 3] {
    let limited = |id: &str, agent: &str, parents: &[&str], limit| {
        let mut claims = claims(id, agent, parents);
        claims.budget.max_network_bytes = Some(limit);
        claims.budget.max_tokens = Some(limit);
        claims
    };
    let [most, a, b] = limits;
    let root = issue(limited("root", "lead", &[], most), &key()).unwrap();
    let helper = |id, limit: u64| {
        delegate(&root, limited(id, "helper", &["root"], limit.min(most)), &key()).unwrap()
    };
    let (a, b) = (helper("a", a), helper("b", b));
    [root, a, b]
}

#[test]
fn invariant_13_only_an_approved_action_goes_beyond_a_budget() {
    let [root, ..] = family([100, 0, 0]);
    let mut budgets = Budgets::default();
    budgets.reserve("plain", &ids(&root), bytes(60), &root, false);
    // What there is, and then nothing.
    let (charge, more) = budgets.plan("plain", Step::Extend(50)).unwrap();
    assert_eq!((charge.used, more), (bytes(100), 40));
    budgets.apply(Some("plain"), &charge);
    assert_eq!(budgets.plan("plain", Step::Extend(1)).unwrap().1, 0);
    assert_eq!(budgets.plan_unasked(&root, 1).1, 0);
    let shortage = &budgets.shortages(&root, &Usage::default())[0];
    assert_eq!((shortage.budget, shortage.used), (BudgetKind::NetworkBytes, 100));

    budgets.reserve("approved", &ids(&root), bytes(10), &root, true);
    // More than was asked for, so that not every piece of a transfer is an event.
    assert!(budgets.plan("approved", Step::Extend(5_000)).unwrap().1 >= 5_000);
    // Only so far, and only that one.
    let most = budgets.plan("approved", Step::Extend(u64::MAX)).unwrap().1;
    assert_eq!(most, (16 << 20) - 10);
    assert_eq!(budgets.plan("plain", Step::Extend(1)).unwrap().1, 0);
    assert!(budgets.plan("another", Step::Extend(1)).is_none());

    // After a restart nobody knows the limits of what was open, or who agreed.
    budgets.reserve("before", &ids(&root), bytes(10), &[], true);
    for step in [Step::Extend(1), Step::Finish(1)] {
        assert_eq!(budgets.plan("before", step).unwrap().1, 0);
    }
}

#[derive(Clone, Debug)]
enum Use {
    Reserve(u64),
    Unasked(u64),
    Extend(usize, u64),
    Finish(usize, u64),
    /// This many percent of what was reserved.
    Settle(usize, u64),
}

fn uses() -> impl Strategy<Value = (usize, Use)> {
    let one = prop_oneof![
        (0u64..400).prop_map(Use::Reserve),
        (0u64..400).prop_map(Use::Unasked),
        (0usize..9, 0u64..400).prop_map(|(n, bytes)| Use::Extend(n, bytes)),
        (0usize..9, 0u64..400).prop_map(|(n, bytes)| Use::Finish(n, bytes)),
        (0usize..9, 0u64..=100).prop_map(|(n, part)| Use::Settle(n, part)),
    ];
    (0usize..3, one)
}

proptest! {
    /// Whatever agents of one tree do in any order, nobody passes a limit, and
    /// what is on record gives the same amounts again.
    #[test]
    fn invariant_13_no_order_of_charges_passes_a_limit(
        limits in [0u64..1500, 0u64..900, 0u64..900],
        steps in prop::collection::vec(uses(), 1..60),
    ) {
        let family = family(limits);
        let (mut budgets, mut again) = (Budgets::default(), Budgets::default());
        let mut decisions = Vec::new();
        for (who, step) in steps {
            let chain = &family[who];
            let step = match step {
                Use::Reserve(amount) => {
                    let wanted = Usage { tokens: amount / 2, ..bytes(amount) };
                    if budgets.shortages(chain, &wanted).is_empty() {
                        let id = decisions.len().to_string();
                        budgets.reserve(&id, &ids(chain), wanted, chain, false);
                        again.reserve(&id, &ids(chain), wanted, &[], false);
                        decisions.push(id);
                    }
                    continue;
                }
                Use::Unasked(amount) => {
                    let (charge, granted) = budgets.plan_unasked(chain, amount);
                    prop_assert!(granted <= amount);
                    budgets.apply(None, &charge);
                    again.apply(None, &charge);
                    continue;
                }
                Use::Extend(n, amount) => (n, Step::Extend(amount)),
                Use::Finish(n, amount) => (n, Step::Finish(amount)),
                Use::Settle(n, part) => {
                    let open = decisions.get(n).and_then(|id| budgets.reserved(id));
                    let now = open.unwrap_or_default();
                    let used = Usage {
                        tokens: now.tokens * part / 100,
                        ..bytes(now.network_bytes * part / 100)
                    };
                    (n, Step::Settle(used))
                }
            };
            let Some(id) = decisions.get(step.0) else { continue };
            if let Some((charge, _)) = budgets.plan(id, step.1) {
                budgets.apply(Some(id), &charge);
                again.apply(Some(id), &charge);
            }
            let used = |id: &str| budgets.used(id);
            for token in family.iter().filter_map(|chain| chain.last()) {
                let (id, budget) = (&token.claims.revocation_id, &token.claims.budget);
                prop_assert!(Some(used(id).network_bytes) <= budget.max_network_bytes);
                prop_assert!(Some(used(id).tokens) <= budget.max_tokens);
                prop_assert_eq!(used(id), again.used(id));
            }
            let helpers = used("a").network_bytes + used("b").network_bytes;
            prop_assert!(helpers <= used("root").network_bytes);
        }
    }

    /// Whatever is delegated, it never allows what its parent does not.
    #[test]
    fn invariant_10_delegation_never_adds_a_right(
        operations in prop::collection::vec(prop::sample::select(vec![
            OperationKind::McpTool, OperationKind::HttpRequest, OperationKind::FileOpen,
        ]), 0..3),
        resources in prop::collection::btree_set("(email\\.|email|\\*|em\\*|email\\.send|email\\.\\*|x)", 0..3),
        calls in 0u64..8, children in 0u32..4, expires in 990u64..1010,
        target in "(email\\.send|email\\.read|email|x|shell)",
        now in 985u64..1010,
    ) {
        let mut wanted = claims("child", "helper", &["root"]);
        wanted.operations = operations;
        wanted.resources = resources.into_iter().map(ResourceScope).collect();
        wanted.budget = CapabilityBudget {
            max_calls: calls,
            max_children: children,
            ..Default::default()
        };
        wanted.expires_at_ms = expires;
        if let Ok(chain) = delegate(&root(), wanted, &key()) {
            let ledger = ledger();
            let request = |agent| action(agent, OperationKind::McpTool, &target);
            if ledger.check(&chain, &request("helper"), now).is_ok() {
                prop_assert_eq!(ledger.check(&root(), &request("lead"), now), Ok(()));
            }
        }
    }
}
