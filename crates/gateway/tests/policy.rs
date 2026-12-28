//! Policies in the gateway's own language, next to the Cedar ones it ships.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

mod support;

use agent_os_contracts::POLICY_SCHEMA;
use agent_os_gateway::{Config, ConfigError};
use agent_os_policy_dsl::{check, compile, ir::Question, migrate};
use agent_os_policy_engine::POLICY;
use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityUid, PolicyId, PolicySet, Request, Schema,
};
use serde_json::{Value, json};
use std::str::FromStr;
use support::*;

const FLAGS: [&str; 11] = [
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
];
/// The settings of each preset.
const PRESETS: [[bool; 4]; 3] =
    [[false, false, false, true], [true, false, true, false], [true, true, true, false]];

/// Every combination of facts that the shipped policy can see.
fn contexts() -> Vec<Value> {
    let mut all = Vec::new();
    for tier in ["LOW", "MEDIUM", "HIGH"] {
        for preset in PRESETS {
            for bits in 0..1 << FLAGS.len() {
                let mut facts = json!({
                    "tier": tier, "operation": "mcp_tool", "parts": [], "parts_tainted": [],
                    "parts_unverified": [], "destinations": [],
                    "cfg_allow_trusted_authority": preset[0],
                    "cfg_confirm_high_influence": preset[1],
                    "cfg_confirm_medium_influence": preset[2],
                    "cfg_block_unknown": preset[3],
                });
                for (index, name) in FLAGS.iter().enumerate() {
                    facts[*name] = json!((bits >> index) & 1 == 1);
                }
                all.push(facts);
            }
        }
    }
    all
}

fn load(cedar: &str) -> PolicySet {
    let mut set = PolicySet::new();
    for policy in PolicySet::from_str(cedar).unwrap().policies() {
        set.add(policy.new_id(PolicyId::new(policy.annotation("id").unwrap()))).unwrap();
    }
    set
}

/// The shipped rules, rewritten in the language and compiled again, give the
/// same answers for the same reasons, whatever the facts.
#[test]
fn the_migrated_policy_decides_like_the_shipped_one() {
    let source = migrate(POLICY).unwrap();
    let policy = check(&source).0.unwrap();
    let (shipped, compiled) = (load(POLICY), load(&compile(&source).unwrap()));
    assert_eq!(compiled.policies().count(), shipped.policies().count());
    let schema = Schema::from_cedarschema_str(POLICY_SCHEMA).unwrap().0;
    let contexts = contexts();
    assert_eq!(contexts.len(), 3 * 3 * 2048);
    std::thread::scope(|scope| {
        for part in contexts.chunks(contexts.len().div_ceil(8)) {
            let (shipped, compiled, schema, policy) = (&shipped, &compiled, &schema, &policy);
            scope.spawn(move || {
                let uid = |text: &str| EntityUid::from_str(text).unwrap();
                let (authorizer, none) = (Authorizer::new(), Entities::empty());
                for facts in part {
                    for with_confirmation in [false, true] {
                        let action = uid(match with_confirmation {
                            false => r#"Action::"execute""#,
                            true => r#"Action::"execute_with_confirmation""#,
                        });
                        let context =
                            Context::from_json_value(facts.clone(), Some((schema, &action)));
                        let (agent, tool) = (uid(r#"Agent::"a""#), uid(r#"Operation::"t""#));
                        let request =
                            Request::new(agent, action, tool, context.unwrap(), None).unwrap();
                        let ask = |set| {
                            let answer = authorizer.is_authorized(&request, set, &none);
                            let reasons = answer.diagnostics().reason();
                            let mut rules: Vec<_> = reasons.map(ToString::to_string).collect();
                            rules.sort();
                            (answer.decision() == Decision::Allow, rules)
                        };
                        let expected = ask(shipped);
                        assert_eq!(ask(compiled), expected, "{facts}");
                        let question =
                            Question { agent: "a", target: "t", with_confirmation, facts };
                        let (allowed, mut rules) = policy.ask(&question);
                        rules.sort_unstable();
                        assert_eq!(
                            (allowed, rules.iter().map(|r| r.to_string()).collect()),
                            expected
                        );
                    }
                }
            });
        }
    });
}

#[test]
fn a_policy_file_decides_on_real_actions() {
    let setup = balanced();
    let path = setup.path("agenttaint.json");
    let load = |policy: &str| {
        std::fs::write(setup.path("team.policy"), policy).unwrap();
        let mut config = setup.config.clone();
        config.policy_file = Some("team.policy".into());
        std::fs::write(&path, serde_json::to_string(&config).unwrap()).unwrap();
        Config::load(&path)
    };
    let config = load(
        r#"
        let partner = some destination in ["dana@partner.example"];
        block no-partners when partner and recipient is trusted;
        guard ask-first when target is "crm.update" and not approval_validated;
        confirm ask-first-confirm when target is "crm.update";
        block no-pages when registrable_domain is tainted and reaches network;
        "#,
    )
    .unwrap();
    let own = Setup { config, dir: setup.dir };
    let mut firewall = own.firewall();
    see_user(firewall.gateway(), "Write to dana@partner.example and ann@corp.example");
    let mut reason = |tool: &str, arguments: Value| {
        let _ = firewall.from_client(&call(1, tool, arguments));
        firewall.close_channel("");
        let log = std::fs::read_to_string(&own.config.audit_log).unwrap();
        let last: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
        let decision = &last["payload"]["decision"];
        format!(
            "{} {}",
            decision["verdict"].as_str().unwrap(),
            decision["reason_code"].as_str().unwrap()
        )
    };
    let mail = |to: &str| json!({"to": to, "body": "hi"});
    assert_eq!(reason("email.send", mail("dana@partner.example")), "BLOCK no-partners");
    assert!(reason("email.send", mail("ann@corp.example")).starts_with("ALLOW"));
    assert!(reason("crm.update", json!({"note": "x"})).starts_with("CONFIRM"));
}

#[test]
fn a_policy_file_with_a_mistake_stops_the_start() {
    let setup = balanced();
    let path = setup.path("agenttaint.json");
    let mut config = setup.config.clone();
    config.policy_file = Some("team.policy".into());
    std::fs::write(&path, serde_json::to_string(&config).unwrap()).unwrap();
    std::fs::write(setup.path("team.policy"), "allow everything;").unwrap();
    let error = Config::load(&path).unwrap_err();
    assert!(matches!(error, ConfigError::Policy(..)));
    assert!(error.to_string().contains("1:7: everything lets untrusted input reach"), "{error}");
}
