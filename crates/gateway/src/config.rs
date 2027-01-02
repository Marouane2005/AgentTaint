use crate::Role;
use crate::budgets::BudgetsConfig;
use crate::policy_bundle::{Activation, BundleError, PolicyBundleConfig};
use crate::privacy::PrivacyConfig;
use crate::rewind::RewindConfig;
use agent_os_audit_log::{
    KeyError, SigningKey, VerifyingKey, read_signing_key, read_verifying_key,
};
use agent_os_contracts::{
    ArgumentKind, ContractVersion, NetworkPolicy, ResourceLimits, RiskTier, SandboxSpec, Trust,
};
use agent_os_policy_dsl::compile;
use agent_os_policy_engine::PolicyConfig;
use agent_os_scheduler::Limits;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use url::{Host, Url};

const CONFIG_VERSION: u32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("invalid configuration in {path}: {source}")]
    Syntax { path: PathBuf, source: serde_json::Error },
    #[error("configuration version {0} is not supported (this program reads {CONFIG_VERSION})")]
    Version(u32),
    #[error("{0} is inside the workspace, where commands could change it")]
    Exposed(PathBuf),
    #[error("agents can only be told apart by their capabilities, and none are configured")]
    AgentsWithoutCapabilities,
    #[error("budgets are limits of capabilities, and none are configured")]
    BudgetsWithoutCapabilities,
    #[error(
        "the model endpoint {0:?} must be like http://host:port: requests can only be counted where they can be read"
    )]
    ModelEndpoint(String),
    #[error("{0} is not valid:\n{1}")]
    Policy(PathBuf, String),
    #[error("the policy bundle is refused: {0}")]
    Bundle(#[from] BundleError),
    #[error(
        "`policy` and `policy_file` are not signed, so they cannot be used with `policy_bundle`"
    )]
    UnsignedPolicy,
    #[error("the policy of this configuration was not loaded")]
    PolicyNotLoaded,
    #[error("anchoring needs a witness, a timestamp authority or both")]
    NoAnchor,
    #[error("the issuer {0:?} must be an https:// address without query or credentials")]
    Issuer(String),
    #[error(transparent)]
    Key(#[from] KeyError),
}

/// What the operator knows about one tool.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolConfig {
    pub risk: RiskTier,
    /// Trusted results can vouch for later arguments. Only for tools whose
    /// output no third party can influence.
    #[serde(default = "untrusted")]
    pub result_trust: Trust,
    /// Argument kinds, where the name and value do not give them away.
    #[serde(default)]
    pub arguments: BTreeMap<String, ArgumentKind>,
}

impl ToolConfig {
    /// The configured kind of an argument. Many tools read `To` as `to`.
    pub(crate) fn kind_of(&self, name: &str) -> Option<ArgumentKind> {
        // Through upper case, so that letters such as the Kelvin sign match too.
        let fold = |text: &str| text.to_uppercase().to_lowercase();
        let alike = || self.arguments.iter().find(|(own, _)| fold(own) == fold(name));
        self.arguments.get(name).or_else(|| alike().map(|(_, kind)| kind)).copied()
    }
}

fn untrusted() -> Trust {
    Trust::Untrusted
}

/// Where the gateway runs commands and opens files for the agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceConfig {
    /// The only folder that is read and written. Trusted as if it were in the
    /// allowlist.
    pub root: PathBuf,
    /// What commands may read besides the system's programs.
    #[serde(default)]
    pub read_only_paths: Vec<PathBuf>,
    #[serde(default)]
    pub environment: Vec<(String, String)>,
    #[serde(default)]
    pub network: NetworkPolicy,
    pub limits: ResourceLimits,
    /// The sandbox that commands run in: a program next to the gateway, or a
    /// path.
    #[serde(default = "process_sandbox")]
    pub sandbox: PathBuf,
    /// Logs what commands were refused. The sandbox has to know `--denials`,
    /// as `agenttaint-sandbox-ebpf` does.
    #[serde(default)]
    pub denials: bool,
    /// Decides on every file that a command opens, creates, renames or removes.
    /// The sandbox has to know `--files`, as `agenttaint-sandbox` does. Without
    /// it, a command may use all of the folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<FilesConfig>,
}

/// How the files of commands are decided on.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesConfig {
    /// Folders in `read_only_paths` with programs. Commands may start them, and
    /// what is in there counts as part of the system.
    #[serde(default)]
    pub programs: Vec<PathBuf>,
}

/// Makes every action need a capability token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityConfig {
    pub issuer_public_key: PathBuf,
    /// Where `capability revoke` leaves revocations.
    pub revocations_dir: PathBuf,
}

impl CapabilityConfig {
    pub(crate) fn issuer_key(&self) -> Result<VerifyingKey, ConfigError> {
        Ok(read_verifying_key(&self.issuer_public_key)?)
    }
}

/// Lets several agents share a session: they start others, send each other
/// messages and are kept within bounds. Needs capabilities.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentsConfig {
    /// The issuer's private key. With it, agents can start others on their own;
    /// without it, only the operator can.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_key: Option<PathBuf>,
    #[serde(default)]
    pub limits: Limits,
}

/// Lets people sign in to the dashboard, or to the fleet page, at an OpenID
/// Connect provider.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignInConfig {
    /// Exactly as the provider writes it in its tokens.
    pub issuer: String,
    pub client_id: String,
    /// Left out for a public client, which has PKCE alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_file: Option<PathBuf>,
    /// Asked for besides `openid`.
    #[serde(default = "scopes")]
    pub scopes: Vec<String>,
    #[serde(default = "groups_claim")]
    pub groups_claim: String,
    /// Role by group. Nobody gets in without one of these groups.
    pub roles: BTreeMap<String, Role>,
    /// A session ends after this time, whatever is done in it.
    #[serde(default = "session_minutes")]
    pub session_minutes: NonZeroU32,
    /// Whether links with an access token open the dashboard as well.
    #[serde(default = "yes")]
    pub links: bool,
}

impl SignInConfig {
    /// Refuses an issuer that others could listen in on or pass for, and makes
    /// the path relative to `base`.
    pub(crate) fn settle(&mut self, base: &Path) -> Result<(), ConfigError> {
        let issuer = Url::parse(&self.issuer).ok().filter(is_private);
        if !issuer.is_some_and(|url| url.query().is_none() && url.fragment().is_none()) {
            return Err(ConfigError::Issuer(self.issuer.clone()));
        }
        self.client_secret_file = self.client_secret_file.take().map(|file| base.join(file));
        Ok(())
    }
}

/// Lets a fleet page on another machine ask for answers and stops here. The
/// approver's key stays on this side, and so does the word on who may do what.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetAccess {
    /// Of the page: its `fleet.pub`.
    pub public_key: PathBuf,
    /// What `fleet.json` calls this gateway and its tenant. A request for any
    /// other is refused.
    pub tenant: String,
    pub gateway: String,
    /// Role by the name that a person has on the page. It limits what the page
    /// says about them; whoever is not listed can do nothing here.
    pub people: BTreeMap<String, Role>,
}

/// Gives every checkpoint of the log to somebody else, so that whoever has the
/// log key cannot sign another history unnoticed. While one of them cannot be
/// reached, nothing is released.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchoringConfig {
    /// A file that somebody else controls and the gateway can only append to.
    /// It is not created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_authority: Option<TimestampConfig>,
}

/// An authority that speaks RFC 3161 over HTTP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimestampConfig {
    /// `http://` is good enough: it learns only a digest, and its answers are
    /// signed.
    pub url: Url,
    /// Its root certificates in PEM.
    pub certificates: PathBuf,
}

fn scopes() -> Vec<String> {
    ["profile", "email"].map(str::to_owned).into()
}
fn groups_claim() -> String {
    "groups".into()
}
fn session_minutes() -> NonZeroU32 {
    NonZeroU32::MIN.saturating_add(8 * 60 - 1)
}
fn yes() -> bool {
    true
}

/// Whether what is sent to this address stays between the two ends. Plain HTTP
/// is good enough only for a provider on this machine.
pub(crate) fn is_private(url: &Url) -> bool {
    let is_here = match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    let is_plain = url.username().is_empty() && url.password().is_none();
    is_plain && (url.scheme() == "https" || (url.scheme() == "http" && is_here))
}

/// Gateway configuration, read from JSON. Unknown keys are errors, and
/// relative paths are relative to the file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    pub agent_id: String,
    #[serde(default)]
    pub policy: PolicyConfig,
    /// Appended to `policy.extra_policies`. A `.policy` file is compiled first;
    /// any other is Cedar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_file: Option<PathBuf>,
    /// Where that file is, and the policies it was added to. Set by
    /// [`Self::load`].
    #[serde(skip)]
    pub policy_source: Option<(PathBuf, String)>,
    /// Takes the whole policy from a signed bundle instead. Without it, the
    /// policy is what the two above say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_bundle: Option<PolicyBundleConfig>,
    /// The bundle that `policy` came from. Set by [`Self::load`].
    #[serde(skip)]
    pub bundle: Option<Activation>,
    /// Values and scopes trusted in every session: `*@corp.example`,
    /// `https://api.example/v1/`, `/workspace/`, or an exact value.
    #[serde(default)]
    pub allowlist: Vec<String>,
    #[serde(default)]
    pub tools: BTreeMap<String, ToolConfig>,
    /// For tools not listed in `tools`.
    #[serde(default = "high")]
    pub default_risk: RiskTier,
    pub audit_log: PathBuf,
    pub audit_signing_key: PathBuf,
    #[serde(default = "checkpoint_every")]
    pub checkpoint_every: u64,
    /// Without it, only copies elsewhere show that the log was rewritten.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchoring: Option<AnchoringConfig>,
    /// Without it, the log has destinations, commands and excerpts in clear text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy: Option<PrivacyConfig>,
    pub approver_public_key: PathBuf,
    /// Where `approve` leaves tokens for held calls.
    pub approvals_dir: PathBuf,
    /// Internal addresses the egress proxy may connect to, as `host:port`.
    /// Such a destination must also be trusted to be reached.
    #[serde(default)]
    pub egress_allow_internal: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<WorkspaceConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<CapabilityConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agents: Option<AgentsConfig>,
    /// What models cost and who may report their use. Limits need no more than
    /// `capabilities`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budgets: Option<BudgetsConfig>,
    /// Everything needed to make the decisions again goes to this file, in clear
    /// text unless there is `privacy`. Off if left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording: Option<PathBuf>,
    /// Journals the calls of the tools in a contract, so that none is lost sight
    /// of. Off if left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewind: Option<RewindConfig>,
    /// Without it, only links with an access token open the dashboard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<SignInConfig>,
    /// Without it, nothing can be answered or stopped from a fleet page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet: Option<FleetAccess>,
    #[serde(default = "max_session_bytes")]
    pub max_session_bytes: usize,
    #[serde(default = "decision_timeout_ms")]
    pub decision_timeout_ms: u64,
}

fn process_sandbox() -> PathBuf {
    "agenttaint-sandbox".into()
}
fn high() -> RiskTier {
    RiskTier::High
}
fn checkpoint_every() -> u64 {
    64
}
fn max_session_bytes() -> usize {
    16 << 20
}
fn decision_timeout_ms() -> u64 {
    2_000
}

fn read(path: &Path) -> Result<String, ConfigError> {
    std::fs::read_to_string(path)
        .map_err(|source| ConfigError::Io { path: path.to_owned(), source })
}

/// Policies in Cedar, with those that `text` of the file `path` adds.
pub(crate) fn with_file(policies: &str, path: &Path, text: &str) -> Result<String, String> {
    let added = match path.extension().is_some_and(|e| e == "policy") {
        true => compile(text)?,
        false => text.to_owned(),
    };
    Ok(format!("{policies}\n{added}"))
}

impl WorkspaceConfig {
    /// How the sandbox is told to ask at `socket`, if it is to.
    pub(crate) fn ask_at(&self, socket: &Path) -> Vec<OsString> {
        let Some(files) = &self.files else { return Vec::new() };
        let programs = files.programs.iter().flat_map(|p| ["--programs".into(), p.into()]);
        ["--files".into(), socket.into()].into_iter().chain(programs).collect()
    }

    /// What a command in the workspace gets.
    pub(crate) fn spec(
        &self,
        agent_id: &str,
        session_id: &str,
        command: &str,
        working_dir: &Path,
    ) -> SandboxSpec {
        SandboxSpec {
            contract_version: ContractVersion::CURRENT,
            agent_id: agent_id.to_owned(),
            session_id: session_id.to_owned(),
            command: ["/bin/sh", "-c", command].map(str::to_owned).to_vec(),
            working_dir: working_dir.to_owned(),
            environment: self.environment.clone(),
            read_only_paths: self.read_only_paths.clone(),
            writable_paths: vec![self.root.clone()],
            network: self.network.clone(),
            limits: self.limits.clone(),
        }
    }
}

impl Config {
    /// A configuration for the layout `init` creates.
    pub fn starter() -> Self {
        let tool =
            |risk| ToolConfig { risk, result_trust: Trust::Untrusted, arguments: BTreeMap::new() };
        let tools = [
            ("email.read", RiskTier::Low),
            ("email.send", RiskTier::High),
            ("filesystem.read", RiskTier::Low),
            ("filesystem.write", RiskTier::Medium),
            ("http.get", RiskTier::Low),
            ("http.post", RiskTier::High),
            ("shell.execute", RiskTier::High),
        ];
        Self {
            version: CONFIG_VERSION,
            agent_id: "agent".into(),
            policy: PolicyConfig::default(),
            policy_file: None,
            policy_source: None,
            policy_bundle: None,
            bundle: None,
            allowlist: Vec::new(),
            tools: tools.map(|(name, risk)| (name.to_owned(), tool(risk))).into(),
            default_risk: high(),
            audit_log: "audit.log".into(),
            audit_signing_key: "log.key".into(),
            checkpoint_every: checkpoint_every(),
            anchoring: None,
            privacy: None,
            approver_public_key: "approver.pub".into(),
            approvals_dir: "approvals".into(),
            egress_allow_internal: Vec::new(),
            workspace: None,
            capabilities: None,
            agents: None,
            budgets: None,
            recording: None,
            rewind: None,
            sign_in: None,
            fleet: None,
            max_session_bytes: max_session_bytes(),
            decision_timeout_ms: decision_timeout_ms(),
        }
    }

    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let mut config = Self::load_without_policy(path)?;
        if let Some(bundle) = &config.policy_bundle {
            if config.policy_file.is_some() || config.policy != PolicyConfig::default() {
                return Err(ConfigError::UnsignedPolicy);
            }
            let (policy, activation) = bundle.open(&read(&bundle.file)?)?;
            (config.policy, config.bundle) = (policy, Some(activation));
        }
        if let Some(path) = config.policy_file.take() {
            let policies = with_file(&config.policy.extra_policies, &path, &read(&path)?)
                .map_err(|e| ConfigError::Policy(path.clone(), e))?;
            let before = std::mem::replace(&mut config.policy.extra_policies, policies);
            config.policy_source = Some((path, before));
        }
        Ok(config)
    }

    /// For what decides nothing, and has to work while the policy cannot be
    /// loaded. A gateway does not open with it.
    pub fn load_without_policy(path: &Path) -> Result<Self, ConfigError> {
        /// Read first: what else another version has would only look like typos.
        #[derive(Deserialize)]
        struct Version {
            version: u32,
        }
        let syntax = |source| ConfigError::Syntax { path: path.to_owned(), source };
        let text = read(path)?;
        let Version { version } = serde_json::from_str(&text).map_err(syntax)?;
        if version != CONFIG_VERSION {
            return Err(ConfigError::Version(version));
        }
        let mut config: Self = serde_json::from_str(&text).map_err(syntax)?;
        let base = path.parent().unwrap_or(Path::new("."));
        for file in [
            &mut config.audit_log,
            &mut config.audit_signing_key,
            &mut config.approver_public_key,
            &mut config.approvals_dir,
        ] {
            *file = base.join(&*file);
        }
        config.recording = config.recording.take().map(|file| base.join(file));
        config.policy_file = config.policy_file.take().map(|file| base.join(file));
        if let Some(rewind) = &mut config.rewind {
            rewind.contract = base.join(&rewind.contract);
        }
        if let Some(privacy) = &mut config.privacy {
            privacy.keys = base.join(&privacy.keys);
        }
        if let Some(bundle) = &mut config.policy_bundle {
            bundle.file = base.join(&bundle.file);
            for key in &mut bundle.publisher_public_keys {
                *key = base.join(&*key);
            }
        }
        if let Some(sign_in) = &mut config.sign_in {
            sign_in.settle(base)?;
        }
        if let Some(fleet) = &mut config.fleet {
            fleet.public_key = base.join(&fleet.public_key);
        }
        if let Some(anchoring) = &mut config.anchoring {
            anchoring.witness = anchoring.witness.take().map(|file| base.join(file));
            if let Some(authority) = &mut anchoring.timestamp_authority {
                authority.certificates = base.join(&authority.certificates);
            } else if anchoring.witness.is_none() {
                return Err(ConfigError::NoAnchor);
            }
        }
        if let Some(capabilities) = &mut config.capabilities {
            for file in [&mut capabilities.issuer_public_key, &mut capabilities.revocations_dir] {
                *file = base.join(&*file);
                // Without its folder, a revocation would go unnoticed.
                std::fs::metadata(&*file)
                    .map_err(|source| ConfigError::Io { path: file.clone(), source })?;
            }
        }
        if let Some(agents) = &mut config.agents {
            if config.capabilities.is_none() {
                return Err(ConfigError::AgentsWithoutCapabilities);
            }
            agents.issuer_key = agents.issuer_key.take().map(|file| base.join(file));
        }
        if let Some(budgets) = &mut config.budgets {
            if config.capabilities.is_none() {
                return Err(ConfigError::BudgetsWithoutCapabilities);
            }
            budgets.settle(base)?;
        }
        if let Some(workspace) = &mut config.workspace {
            let real = |path: &Path| {
                std::fs::canonicalize(path)
                    .map_err(|source| ConfigError::Io { path: path.to_owned(), source })
            };
            workspace.root = real(&base.join(&workspace.root))?;
            let has_folder = workspace.sandbox.components().count() > 1;
            if has_folder {
                workspace.sandbox = real(&base.join(&workspace.sandbox))?;
            }
            // Whoever may write there could forge the log, approve itself or
            // change the rules.
            let of_capabilities = config.capabilities.iter();
            let of_capabilities =
                of_capabilities.flat_map(|c| [&c.issuer_public_key, &c.revocations_dir]);
            let own = [
                path,
                &config.audit_log,
                &config.audit_signing_key,
                &config.approver_public_key,
                &config.approvals_dir,
            ];
            let issuer_key = config.agents.iter().filter_map(|a| a.issuer_key.as_ref());
            let client_secret = config.sign_in.iter().filter_map(|s| s.client_secret_file.as_ref());
            let reporter = config.budgets.iter();
            let reporter = reporter.filter_map(|b| b.reporter_secret_file.as_ref());
            let fleet_key = config.fleet.iter().map(|f| &f.public_key);
            let bundle = config.policy_bundle.iter();
            let bundle = bundle.flat_map(|b| b.publisher_public_keys.iter().chain([&b.file]));
            let anchoring = config.anchoring.as_ref();
            let witness = anchoring.and_then(|a| a.witness.as_ref());
            let certificates = anchoring.and_then(|a| a.timestamp_authority.as_ref());
            let more = of_capabilities
                .chain(issuer_key)
                .chain(client_secret)
                .chain(reporter)
                .chain(fleet_key)
                .chain(witness)
                .chain(certificates.map(|a| &a.certificates))
                .chain(config.privacy.iter().map(|p| &p.keys))
                .chain(&config.recording)
                .chain(&config.policy_file)
                .chain(config.rewind.iter().map(|r| &r.contract))
                .chain(bundle)
                .map(PathBuf::as_path);
            // Nor may a command replace the sandbox of the next one.
            let sandbox = has_folder.then_some(workspace.sandbox.as_path());
            for file in own.into_iter().chain(more).chain(sandbox) {
                let folder = file.parent().filter(|p| !p.as_os_str().is_empty());
                let folder = real(folder.unwrap_or(Path::new(".")))?;
                if folder.join(file.file_name().unwrap_or_default()).starts_with(&workspace.root) {
                    return Err(ConfigError::Exposed(file.to_owned()));
                }
            }
        }
        Ok(config)
    }

    /// Without this, a policy that is still to be loaded would count as none.
    pub(crate) fn demand_policy(&self) -> Result<(), ConfigError> {
        let is_loaded =
            self.policy_file.is_none() && self.policy_bundle.is_some() == self.bundle.is_some();
        if is_loaded { Ok(()) } else { Err(ConfigError::PolicyNotLoaded) }
    }

    /// The sandbox program for commands. `gateway` is the gateway's own.
    pub fn sandbox(&self, gateway: &Path) -> PathBuf {
        let name = self.workspace.as_ref().map_or_else(process_sandbox, |w| w.sandbox.clone());
        // An absolute path replaces all of it.
        gateway.with_file_name(name)
    }

    pub(crate) fn log_key(&self) -> Result<SigningKey, ConfigError> {
        Ok(read_signing_key(&self.audit_signing_key)?)
    }

    pub(crate) fn approver_key(&self) -> Result<VerifyingKey, ConfigError> {
        Ok(read_verifying_key(&self.approver_public_key)?)
    }
}
