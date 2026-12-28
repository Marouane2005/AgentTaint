//! An operator who gives out capabilities on the command line.
#![allow(dead_code)]

use super::*;
use agent_os_gateway::{CapabilityConfig, Chain};
use std::process::Command;

pub struct Office {
    pub setup: Setup,
}

impl Office {
    pub fn new() -> Self {
        Self::in_setup(Setup::new(Preset::Balanced, vec!["*@corp.example".into()]))
    }

    pub fn in_setup(mut setup: Setup) -> Self {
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

    pub fn cli(&self, arguments: &[&str]) -> String {
        let mut program = Command::new(gateway_program());
        let done = program.arg("capability").args(arguments).output().unwrap();
        assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
        String::from_utf8(done.stdout).unwrap()
    }

    /// A capability for `email.*`, from the operator or from another one.
    pub fn grant(&self, agent: &str, from: Option<&Chain>, more: &[&str]) -> Chain {
        self.grant_in(SESSION, agent, from, more)
    }

    pub fn grant_in(
        &self,
        session: &str,
        agent: &str,
        from: Option<&Chain>,
        more: &[&str],
    ) -> Chain {
        let key = self.setup.path("issuer.key");
        let file = self.setup.path("parent.json");
        let mut arguments = vec![if from.is_some() { "delegate" } else { "issue" }];
        arguments.extend(["--key", key.to_str().unwrap(), "--agent", agent, "--session", session]);
        arguments.extend(["--operation", "mcp_tool", "--resource", "email.*"]);
        if let Some(parent) = from {
            std::fs::write(&file, serde_json::to_string(parent).unwrap()).unwrap();
            arguments.extend(["--from", file.to_str().unwrap()]);
        }
        arguments.extend(more);
        serde_json::from_str(&self.cli(&arguments)).unwrap()
    }

    pub fn revoke(&self, chain: &Chain) {
        let (key, config) = (self.setup.path("issuer.key"), self.setup.path("agenttaint.json"));
        let id = &chain.last().unwrap().claims.revocation_id;
        let (key, config) = (key.to_str().unwrap(), config.to_str().unwrap());
        self.cli(&["revoke", "--key", key, "--config", config, id]);
    }

    pub fn firewall(&self, chain: &Chain) -> McpFirewall {
        let mut firewall = self.setup.firewall();
        firewall.gateway().present(chain.clone());
        firewall
    }

    pub fn last_action(&self) -> Value {
        let log = std::fs::read_to_string(&self.setup.config.audit_log).unwrap();
        serde_json::from_str::<Value>(log.lines().last().unwrap()).unwrap()["payload"].clone()
    }
}
