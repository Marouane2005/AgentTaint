//! Capability tokens as an operator and an agent use them: made on the command
//! line, enforced by the gateway.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

mod support;

use agent_os_gateway::{CapabilityConfig, Chain, Gateway, McpFirewall, Outcome, Route};
use agent_os_policy_engine::Preset;
use serde_json::{Value, json};
use std::process::Command;
use support::*;

struct Office {
    setup: Setup,
}

impl Office {
    fn new() -> Self {
        Self::in_setup(Setup::new(Preset::Balanced, vec!["*@corp.example".into()]))
    }

    fn in_setup(mut setup: Setup) -> Self {
        std::fs::create_dir(setup.path("revocations")).unwrap();
        let office = {
            setup.config.capabilities = Some(CapabilityConfig {
                issuer_public_key: setup.path("issuer.pub"),
                revocations_dir: setup.path("revocations"),
            });
            Self { setup }
        };
        office.cli(&["init", office.setup.dir.path().to_str().unwrap()]);
        let config = serde_json::to_string(&office.setup.config).unwrap();
        std::fs::write(office.setup.path("agenttaint.json"), config).unwrap();
        office
    }

    fn cli(&self, arguments: &[&str]) -> String {
        let mut program = Command::new(env!("CARGO_BIN_EXE_agenttaint-gateway"));
        let done = program.arg("capability").args(arguments).output().unwrap();
        assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
        String::from_utf8(done.stdout).unwrap()
    }

    /// A capability for `email.*`, from the operator or from another one.
    fn grant(&self, agent: &str, from: Option<&Chain>, more: &[&str]) -> Chain {
        let key = self.setup.path("issuer.key");
        let file = self.setup.path("parent.json");
        let mut arguments = vec![if from.is_some() { "delegate" } else { "issue" }];
        arguments.extend(["--key", key.to_str().unwrap(), "--agent", agent, "--session", SESSION]);
        arguments.extend(["--operation", "mcp_tool", "--resource", "email.*"]);
        if let Some(parent) = from {
            std::fs::write(&file, serde_json::to_string(parent).unwrap()).unwrap();
            arguments.extend(["--from", file.to_str().unwrap()]);
        }
        arguments.extend(more);
        serde_json::from_str(&self.cli(&arguments)).unwrap()
    }

    fn revoke(&self, chain: &Chain) {
        let (key, config) = (self.setup.path("issuer.key"), self.setup.path("agenttaint.json"));
        let id = &chain.last().unwrap().claims.revocation_id;
        let (key, config) = (key.to_str().unwrap(), config.to_str().unwrap());
        self.cli(&["revoke", "--key", key, "--config", config, id]);
    }

    fn firewall(&self, chain: &Chain) -> McpFirewall {
        let mut firewall = self.setup.firewall();
        firewall.gateway().present(chain.clone());
        firewall
    }

    fn last_action(&self) -> Value {
        let log = std::fs::read_to_string(&self.setup.config.audit_log).unwrap();
        serde_json::from_str::<Value>(log.lines().last().unwrap()).unwrap()["payload"].clone()
    }
}

/// Calls a tool, presenting `chain` if there is one. Returns the reason of a
/// refusal.
fn try_tool(
    firewall: &mut McpFirewall,
    tool: &str,
    to: &str,
    chain: Option<Value>,
) -> Option<String> {
    let mut call: Value =
        serde_json::from_str(&call(1, tool, json!({"to": to, "body": "hi"}))).unwrap();
    if let Some(chain) = chain {
        call["params"]["_meta"] = json!({ "agenttaint/capability": chain });
    }
    let route = firewall.from_client(&call.to_string());
    firewall.close_channel("");
    match route {
        Route::Forward(text) => {
            assert!(!text.contains("capability"), "the token was passed on: {text}");
            None
        }
        Route::Reply(text) => {
            let reply: Value = serde_json::from_str(&text).unwrap();
            let decision = &reply["result"]["_meta"]["agenttaint/decision"];
            Some(decision["reason"].as_str().unwrap().to_owned())
        }
        Route::Drop => panic!("dropped"),
    }
}

fn send(firewall: &mut McpFirewall, chain: Option<Value>) -> Option<String> {
    try_tool(firewall, "email.send", "dana@corp.example", chain)
}

fn refused(reason: &str) -> Option<String> {
    Some(reason.to_owned())
}

#[test]
fn invariant_09_without_a_capability_nothing_is_released() {
    let office = Office::new();
    let mut none = office.setup.firewall();
    assert_eq!(send(&mut none, None), refused("capability-missing"));
    for unreadable in [json!([]), json!("x"), json!([{"claims": {}}])] {
        assert_eq!(send(&mut none, Some(unreadable)), refused("capability-missing"));
    }
    drop(none);

    let mut lead = office.firewall(&office.grant("agent", None, &[]));
    assert_eq!(send(&mut lead, None), None);
    let other = try_tool(&mut lead, "filesystem.read", "x", None);
    assert_eq!(other, refused("capability-not-granted"));
    // Sending an unreadable one does not fall back to the session's own.
    assert_eq!(send(&mut lead, Some(json!("x"))), refused("capability-missing"));
    // A right to act is not a reason to trust where the action goes.
    let unknown = try_tool(&mut lead, "email.send", "eve@evil.example", None);
    assert_eq!(unknown, refused("confirm-unknown-high-risk"));
}

#[test]
fn invariant_10_a_delegated_capability_acts_for_its_own_agent() {
    let office = Office::new();
    let lead = office.grant("agent", None, &["--children", "1"]);
    let helper = office.grant("helper", Some(&lead), &["--calls", "2"]);
    let mut firewall = office.firewall(&lead);

    assert_eq!(send(&mut firewall, Some(json!(helper))), None);
    let recorded = office.last_action();
    assert_eq!(recorded["action"]["agent_id"], "helper");
    let ids: Vec<_> = helper.iter().map(|t| t.claims.revocation_id.as_str()).collect();
    assert_eq!(recorded["capabilities"], json!(ids));

    // The last link alone is nobody's capability.
    let alone = send(&mut firewall, Some(json!([helper[1]])));
    assert_eq!(alone, refused("capability-invalid"));
    assert_eq!(office.last_action()["action"]["agent_id"], "agent");

    let second = office.grant("second", Some(&lead), &["--calls", "2"]);
    assert_eq!(send(&mut firewall, Some(json!(second))), refused("capability-exhausted"));

    office.revoke(&helper);
    assert_eq!(send(&mut firewall, Some(json!(helper))), refused("capability-revoked"));
    assert_eq!(send(&mut firewall, None), None);
}

#[test]
fn invariant_13_budgets_and_revocations_survive_a_restart() {
    let office = Office::new();
    let chain = office.grant("agent", None, &["--calls", "2"]);
    assert_eq!(send(&mut office.firewall(&chain), None), None);
    // Only what is released counts.
    let mut firewall = office.firewall(&chain);
    assert!(try_tool(&mut firewall, "email.send", "eve@evil.example", None).is_some());
    assert_eq!(send(&mut firewall, None), None);
    drop(firewall);
    assert_eq!(send(&mut office.firewall(&chain), None), refused("capability-exhausted"));

    let next = office.grant("agent", None, &[]);
    office.revoke(&next);
    assert_eq!(send(&mut office.firewall(&next), None), refused("capability-revoked"));
    for file in std::fs::read_dir(office.setup.path("revocations")).unwrap() {
        std::fs::remove_file(file.unwrap().path()).unwrap();
    }
    assert_eq!(send(&mut office.firewall(&next), None), refused("capability-revoked"));
}

#[test]
fn an_approval_cannot_replace_a_capability_and_is_not_spent_on_one() {
    let office = Office::new();
    let mut gateway = Gateway::open(&office.setup.config).unwrap();
    let chain = office.grant("agent", None, &[]);
    let risk = agent_os_contracts::RiskTier::High;
    let mut ask = |chain: &Chain| {
        gateway.authorize_under(chain.clone(), mail("lee@other.example"), risk, None)
    };
    let Outcome::Held { decision, .. } = ask(&chain) else { panic!("not held") };
    let log_key = agent_os_audit_log::read_verifying_key(&office.setup.path("log.pub")).unwrap();
    let key = office.setup.approver_key();
    let approver = agent_os_gateway::Approver::new(&office.setup.config, key, log_key, "mara");
    let time = std::time::Duration::from_secs(60);
    approver.resolve(&decision.decision_id, agent_os_gateway::Resolution::Approve(time)).unwrap();

    let without = ask(&Vec::new());
    assert_eq!(without.decision().reason_code, "capability-missing");
    assert!(matches!(ask(&chain), Outcome::Released(_)), "the approval was lost");
    assert!(matches!(ask(&chain), Outcome::Held { .. }));
}

/// What the kernel layer refuses is reported under the name in the spec.
#[test]
fn a_command_runs_under_the_name_of_the_agent_whose_capability_allowed_it() {
    use agent_os_gateway::workspace::{Workspace, ask, bind};
    use std::os::unix::fs::PermissionsExt;
    let office = Office::in_setup(Setup::with_workspace(Preset::Balanced, vec!["ls".into()]));
    // Stands in for the sandbox and shows what it was given.
    let sandbox = office.setup.path("sandbox");
    std::fs::write(&sandbox, "#!/bin/sh\ncat \"$3\"\n").unwrap();
    std::fs::set_permissions(&sandbox, std::fs::Permissions::from_mode(0o755)).unwrap();
    let root = office.setup.workspace();
    let more = ["--operation", "shell_exec", "--resource", root.to_str().unwrap()];
    let firewall = office.firewall(&office.grant("billing", None, &more));
    let firewall = std::sync::Arc::new(std::sync::Mutex::new(firewall));
    let workspace = Workspace::new(&office.setup.config, firewall, sandbox).unwrap();
    let socket = office.setup.path("agent.sock");
    let listener = bind(&socket).unwrap();
    std::thread::spawn(move || workspace.serve(&listener));

    let done = ask(&socket, &json!({"shell": {"command": "ls"}})).unwrap();
    let spec: Value = serde_json::from_str(done["stdout"].as_str().unwrap()).unwrap();
    assert_eq!((&spec["agent_id"], &spec["session_id"]), (&json!("billing"), &json!(SESSION)));
}

#[test]
fn a_gateway_that_could_not_see_revocations_does_not_start() {
    let office = Office::new();
    std::fs::remove_dir(office.setup.path("revocations")).unwrap();
    assert!(agent_os_gateway::Config::load(&office.setup.path("agenttaint.json")).is_err());
}
