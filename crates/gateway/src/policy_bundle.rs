//! Signed policy bundles, for policies that one place publishes and many
//! gateways load.
//!
//! A bundle is a JSON file. Its hash covers the exact bytes of everything the
//! publisher says, and the signature covers the hash. Nothing in it is used
//! before both are checked. Which version is active is in the audit log, so an
//! older bundle cannot take its place unnoticed.

use crate::config::with_file;
use crate::{Config, ConfigError, StartError};
use agent_os_audit_log::{
    AuditLog, OpenError, SigningKey, VerifyingKey, open_statement, read_verifying_key,
    sign_statement,
};
use agent_os_contracts::{AuditSink, ContractVersion, EventKind, PolicyEngine, sha256_hex};
use agent_os_policy_engine::{CedarPolicyEngine, PolicyConfig};
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};
use serde_json::{json, value::RawValue};
use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

const DOMAIN: &str = "agent-os/policy-bundle/v1\n";
const MAX_BYTES: usize = 1 << 20;

/// Why a bundle is not used.
#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    #[error("the configuration has no `policy_bundle`")]
    NotConfigured,
    #[error("it is longer than {MAX_BYTES} bytes")]
    TooLong,
    #[error("it cannot be read: {0}")]
    Malformed(#[from] serde_json::Error),
    #[error("its content is not what its SHA-256 says")]
    Changed,
    #[error("it is not signed")]
    Unsigned,
    #[error("its publisher {0} is not one of `publisher_public_keys`")]
    UnknownPublisher(String),
    #[error("its signature is not valid")]
    BadSignature,
    #[error("it is for contract version {0:?}, and this gateway has {current}", current = ContractVersion::CURRENT)]
    Contract(String),
    #[error("its policy is not valid: {0}")]
    Policy(String),
    #[error("it is called {found:?}, and this gateway takes {expected:?}")]
    AnotherName { found: String, expected: String },
    #[error("version {found} is older than version {active}, which is active")]
    Older { found: u64, active: u64 },
    #[error("version {0} is active with other content; a changed policy needs a new version")]
    Reused(u64),
}

/// Makes a gateway take its policy from a signed bundle and from nowhere else.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBundleConfig {
    pub file: PathBuf,
    /// What the bundle has to be called. Versions count per name.
    pub name: String,
    /// Any one of these may have signed it.
    pub publisher_public_keys: Vec<PathBuf>,
    /// The one version that is taken although a newer one is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_rollback_to: Option<u64>,
}

/// What a publisher signs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBundle {
    /// The version of the contracts that the policy was written for.
    pub contract_version: ContractVersion,
    pub name: String,
    /// Higher with every change.
    pub version: u64,
    pub created_ms: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// In place of `policy` in a gateway's configuration.
    pub policy: PolicyConfig,
    /// More rules, by file name. As with `policy_file`, a `.policy` file is in
    /// the policy language and any other in Cedar.
    pub files: BTreeMap<String, String>,
}

impl PolicyBundle {
    fn policy(&self) -> Result<PolicyConfig, BundleError> {
        let mut policy = self.policy.clone();
        for (name, text) in &self.files {
            policy.extra_policies = with_file(&policy.extra_policies, Path::new(name), text)
                .map_err(|e| BundleError::Policy(format!("{name}\n{e}")))?;
        }
        Ok(policy)
    }
}

/// Payload of an [`EventKind::PolicyActivated`] event: the bundle that all
/// decisions with this `policy_digest` were made under.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Activation {
    pub name: String,
    pub version: u64,
    pub sha256: String,
    /// The publisher's public key.
    pub publisher: String,
    pub contract_version: ContractVersion,
    pub policy_digest: String,
}

/// A bundle as it is stored, signed or not yet.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleFile {
    /// Kept as it was written, because the hash is over these bytes.
    bundle: Box<RawValue>,
    sha256: String,
    /// The public key it was signed with. Only says which one to try.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    publisher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signature: Option<String>,
}

impl BundleFile {
    /// An unsigned bundle, if a gateway could load it.
    pub fn new(bundle: &PolicyBundle) -> Result<Self, BundleError> {
        let bundle = RawValue::from_string(serde_json::to_string_pretty(bundle)?)?;
        let sha256 = sha256_hex(bundle.get());
        let file = Self { bundle, sha256, publisher: None, signature: None };
        file.contents()?;
        Ok(file)
    }

    /// Reads a bundle whose hash is right. Who made it is still unknown.
    pub fn parse(text: &str) -> Result<Self, BundleError> {
        if text.len() > MAX_BYTES {
            return Err(BundleError::TooLong);
        }
        let file: Self = serde_json::from_str(text)?;
        if sha256_hex(file.bundle.get()) != file.sha256 {
            return Err(BundleError::Changed);
        }
        Ok(file)
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// Signs it, if a gateway could load it.
    pub fn sign(self, key: &SigningKey) -> Result<Self, BundleError> {
        self.contents()?;
        let signature = Some(sign_statement(DOMAIN, &self.sha256, key)?);
        let publisher = Some(hex::encode(key.verifying_key().as_bytes()));
        Ok(Self { publisher, signature, ..self })
    }

    /// The policy, if one of `publishers` signed it and it can be loaded here.
    pub fn verify(
        &self,
        publishers: &[VerifyingKey],
    ) -> Result<(PolicyConfig, Activation), BundleError> {
        let (Some(publisher), Some(signature)) = (&self.publisher, &self.signature) else {
            return Err(BundleError::Unsigned);
        };
        let key = publishers
            .iter()
            .find(|key| hex::encode(key.as_bytes()) == *publisher)
            .ok_or_else(|| BundleError::UnknownPublisher(publisher.clone()))?;
        if open_statement::<String>(DOMAIN, signature, key).as_ref() != Some(&self.sha256) {
            return Err(BundleError::BadSignature);
        }
        self.contents()
    }

    /// The policy, whoever wrote it.
    pub fn contents(&self) -> Result<(PolicyConfig, Activation), BundleError> {
        #[derive(Deserialize)]
        struct Target {
            contract_version: String,
        }
        // First, because another version may have other fields.
        let Target { contract_version } = serde_json::from_str(self.bundle.get())?;
        let known = contract_version.parse().is_ok_and(|v: ContractVersion| {
            // A newer one can have facts that this gateway does not know.
            v <= ContractVersion::CURRENT
        });
        if !known {
            return Err(BundleError::Contract(contract_version));
        }
        let bundle: PolicyBundle = serde_json::from_str(self.bundle.get())?;
        let policy = bundle.policy()?;
        let engine = CedarPolicyEngine::new(policy.clone())
            .map_err(|e| BundleError::Policy(e.to_string()))?;
        let activation = Activation {
            name: bundle.name,
            version: bundle.version,
            sha256: self.sha256.clone(),
            publisher: self.publisher.clone().unwrap_or_default(),
            contract_version: bundle.contract_version,
            policy_digest: engine.policy_digest().to_owned(),
        };
        Ok((policy, activation))
    }
}

impl PolicyBundleConfig {
    /// Everything about a bundle that can be checked without knowing which one
    /// is active.
    pub(crate) fn open(&self, text: &str) -> Result<(PolicyConfig, Activation), ConfigError> {
        let keys = self.publisher_public_keys.iter().map(|file| read_verifying_key(file));
        let keys = keys.collect::<Result<Vec<_>, _>>()?;
        let (policy, new) = BundleFile::parse(text)?.verify(&keys)?;
        if new.name != self.name {
            let (found, expected) = (new.name, self.name.clone());
            return Err(BundleError::AnotherName { found, expected }.into());
        }
        Ok((policy, new))
    }

    /// Whether `new` may take the place of `active`.
    fn check_order(&self, new: &Activation, active: &Activation) -> Result<(), BundleError> {
        let (found, active_version) = (new.version, active.version);
        if new.sha256 == active.sha256 || found > active_version {
            Ok(())
        } else if found == active_version {
            Err(BundleError::Reused(found))
        } else if self.allow_rollback_to == Some(found) {
            Ok(())
        } else {
            Err(BundleError::Older { found, active: active_version })
        }
    }
}

/// Puts a bundle where the gateway loads it from its next start on. One that it
/// would refuse, or that is older than what is there, changes nothing.
pub fn install(config: &Config, text: &str) -> Result<Activation, ConfigError> {
    let settings = config.policy_bundle.as_ref().ok_or(BundleError::NotConfigured)?;
    let (_, new) = settings.open(text)?;
    // A link stays one when the file is replaced.
    let file = settings.file.canonicalize().unwrap_or_else(|_| settings.file.clone());
    let failed = |source: io::Error| ConfigError::Io { path: file.clone(), source };
    let folder = file.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = file.file_name().and_then(|n| n.to_str());
    let name = name.ok_or_else(|| failed(io::ErrorKind::InvalidInput.into()))?;
    // Two at once could otherwise leave the older one. Ends with this function.
    let lock = File::open(folder).map_err(failed)?;
    flock(&lock, FlockOperation::LockExclusive).map_err(|e| failed(e.into()))?;
    match std::fs::read(&file) {
        // One that does not verify protects nothing, and has to be replaceable.
        Ok(bytes) => {
            if let Ok((_, installed)) = settings.open(&String::from_utf8_lossy(&bytes)) {
                settings.check_order(&new, &installed)?;
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(failed(e)),
    }
    crate::approvals::write_whole(folder, name, text).map_err(failed)?;
    Ok(new)
}

/// Refuses a bundle that is older than the one `earlier` has as active, and
/// records one that was not active before. `earlier` are the payloads of all
/// such records in the log.
pub(crate) fn activate(
    config: &Config,
    earlier: &[String],
    log: &mut AuditLog,
    now: u64,
) -> Result<(), StartError> {
    let Some((settings, new)) = config.policy_bundle.as_ref().zip(config.bundle.as_ref()) else {
        return Ok(());
    };
    let refused = |error: BundleError| StartError::Config(error.into());
    // One that cannot be read must not make room for an older version.
    let earlier = earlier.iter().map(|text| serde_json::from_str(text));
    let earlier: Vec<Activation> =
        earlier.collect::<Result<_, _>>().map_err(|e| refused(e.into()))?;
    if let Some(active) = earlier.iter().rev().find(|a| a.name == new.name) {
        settings.check_order(new, active).map_err(refused)?;
    }
    if earlier.last() != Some(new) {
        log.append("", EventKind::PolicyActivated, &json!(new), None, now)
            .map_err(OpenError::from)?;
    }
    Ok(())
}
