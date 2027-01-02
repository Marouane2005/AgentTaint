//! Shared by the gateway's integration tests.
#![allow(dead_code)]

pub mod browser;
pub mod corpus;
pub mod net;
pub mod office;
pub mod provider;

use agent_os_audit_log::{
    ApprovalLedger, AuditLog, Keyring, Mode, SigningKey, generate_key_pair, read_signing_key,
    read_verifying_key,
};
use agent_os_contracts::*;
use agent_os_gateway::replay::{Replay, ReplayError, Report};
use agent_os_gateway::{
    Components, Config, FilesConfig, Gateway, McpFirewall, PrivacyConfig, WorkspaceConfig,
};
use agent_os_policy_engine::{CedarPolicyEngine, Preset};
use agent_os_taint_engine::TaintEngine;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tempfile::TempDir;

pub const SESSION: &str = "s";

/// A directory laid out like `init` does, with its configuration.
pub struct Setup {
    pub dir: TempDir,
    pub config: Config,
}

impl Setup {
    pub fn new(preset: Preset, allowlist: Vec<String>) -> Self {
        Self::create(TempDir::new().unwrap(), preset, allowlist, false)
    }

    /// With an empty folder to run commands and open files in.
    pub fn with_workspace(preset: Preset, allowlist: Vec<String>) -> Self {
        Self::create(TempDir::new().unwrap(), preset, allowlist, true)
    }

    /// The same, where each file that a command uses is decided on. Every command
    /// may use `/tmp`, so the folder cannot be in there.
    pub fn with_files(preset: Preset, allowlist: Vec<String>) -> Self {
        let folder = std::env::temp_dir();
        let folder = if folder.starts_with("/tmp") { "/var/tmp".into() } else { folder };
        let dir = tempfile::tempdir_in(folder).unwrap();
        let mut setup = Self::create(dir, preset, allowlist, true);
        setup.config.workspace.as_mut().unwrap().files = Some(FilesConfig::default());
        setup
    }

    fn create(dir: TempDir, preset: Preset, allowlist: Vec<String>, workspace: bool) -> Self {
        generate_key_pair(dir.path(), "log").unwrap();
        generate_key_pair(dir.path(), "approver").unwrap();
        let mut config = Config::starter();
        std::fs::create_dir(dir.path().join(&config.approvals_dir)).unwrap();
        config.policy.preset = preset;
        config.allowlist = allowlist;
        if workspace {
            std::fs::create_dir(dir.path().join("workspace")).unwrap();
            config.workspace = Some(WorkspaceConfig {
                root: "workspace".into(),
                read_only_paths: Vec::new(),
                environment: Vec::new(),
                denials: false,
                network: NetworkPolicy::DenyAll,
                limits: ResourceLimits {
                    memory_bytes: 512 << 20,
                    max_processes: 16,
                    cpu_millis_per_second: 1000,
                    wall_clock_ms: 20_000,
                },
                sandbox: "agenttaint-sandbox".into(),
                files: None,
            });
        }
        let path = dir.path().join("agenttaint.json");
        std::fs::write(&path, serde_json::to_string(&config).unwrap()).unwrap();
        Self { config: Config::load(&path).unwrap(), dir }
    }

    /// The same, with everything recorded.
    pub fn recorded(mut self) -> Self {
        self.config.recording = Some(self.path("recording"));
        self
    }

    /// The same, with a protected log.
    pub fn protected(mut self, mode: Mode) -> Self {
        let keys = self.path("audit.keys");
        if !keys.exists() {
            Keyring::create(&keys).unwrap();
        }
        self.config.privacy = Some(PrivacyConfig { mode, keys });
        let config = serde_json::to_string(&self.config).unwrap();
        std::fs::write(self.path("agenttaint.json"), config).unwrap();
        self
    }

    pub fn replay(&self) -> Result<Replay, ReplayError> {
        let key = read_verifying_key(&self.path("log.pub")).unwrap();
        let keys = self.config.privacy.as_ref().map(|p| Keyring::read(&p.keys).unwrap());
        let recording = self.config.recording.as_ref().unwrap();
        Ok(Replay::open(&self.config.audit_log, key, recording)?.with_keys(keys))
    }

    /// Every event of the log is reproduced, and always in the same way.
    pub fn check_replay(&self) -> Report {
        let report = self.replay().unwrap().check().unwrap();
        let log = std::fs::read_to_string(&self.config.audit_log).unwrap();
        assert_eq!((report.events, report.skipped), (log.lines().count() as u64, 0));
        assert_eq!(self.replay().unwrap().check().unwrap(), report);
        report
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn workspace(&self) -> PathBuf {
        self.config.workspace.as_ref().unwrap().root.clone()
    }

    pub fn approver_key(&self) -> SigningKey {
        read_signing_key(&self.path("approver.key")).unwrap()
    }

    pub fn firewall(&self) -> McpFirewall {
        McpFirewall::open(&self.config, SESSION).unwrap()
    }

    /// Working components with a clock the test controls.
    pub fn components(&self, now: &Arc<AtomicU64>) -> Components {
        let approver = read_verifying_key(&self.path("approver.pub")).unwrap();
        let key = read_signing_key(&self.path("log.key")).unwrap();
        let mut approvals = ApprovalLedger::new(approver);
        let audit =
            AuditLog::open(&self.config.audit_log, key, 4, 0, |r| approvals.restore(r)).unwrap();
        let now = Arc::clone(now);
        Components {
            taint: Box::new(TaintEngine::new(&self.config.allowlist, 1 << 20).unwrap()),
            policy: Box::new(CedarPolicyEngine::new(self.config.policy.clone()).unwrap()),
            audit: Box::new(audit),
            approvals,
            clock: Box::new(move || now.load(Ordering::SeqCst)),
            decision_timeout: Duration::from_secs(30),
        }
    }
}

pub fn balanced() -> Setup {
    Setup::new(Preset::Balanced, Vec::new())
}

pub fn see_user(gateway: &mut Gateway, text: &str) {
    gateway
        .observe(SESSION, SourceKind::UserInstruction, Trust::Trusted, "task", text.into())
        .unwrap();
}

pub fn see_tool(gateway: &mut Gateway, text: &str) {
    gateway
        .observe(SESSION, SourceKind::ToolResult, Trust::Untrusted, "email.read", text.into())
        .unwrap();
}

pub fn call(id: u64, name: &str, arguments: Value) -> String {
    let params = json!({"name": name, "arguments": arguments});
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params}).to_string()
}

pub fn mail(to: &str) -> ActionRequest {
    let argument = TypedArgument { kind: ArgumentKind::Recipient, value: json!(to) };
    ActionRequest {
        contract_version: ContractVersion::CURRENT,
        agent_id: "agent".into(),
        session_id: SESSION.into(),
        operation: OperationKind::McpTool,
        target: "email.send".into(),
        arguments: [("to".to_owned(), argument)].into(),
        declared_lineage: Default::default(),
        observed_inputs: Vec::new(),
    }
}

/// The sandbox program.
pub fn sandbox_program() -> PathBuf {
    static BUILT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BUILT.get_or_init(|| build("agent-os-sandbox-process", "agenttaint-sandbox")).clone()
}

/// A program of another crate, which is built on demand.
pub fn build(package: &str, program: &str) -> PathBuf {
    let folder = Path::new(gateway_program()).parent().unwrap();
    let mut cargo = std::process::Command::new(std::env::var("CARGO").unwrap());
    cargo.args(["build", "--quiet", "--locked", "-p", package, "--bins"]);
    cargo.arg("--target-dir").arg(folder.parent().unwrap());
    if folder.ends_with("release") {
        cargo.arg("--release");
    }
    assert!(cargo.current_dir(env!("CARGO_MANIFEST_DIR")).status().unwrap().success());
    folder.join(program)
}

/// `env!` is not there for the example that shares this folder.
pub fn gateway_program() -> &'static str {
    option_env!("CARGO_BIN_EXE_agenttaint-gateway").unwrap_or("agenttaint-gateway")
}
