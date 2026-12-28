//! The operator's own policy file, as the dashboard shows and changes it.

use crate::Config;
use crate::approvals::write_whole;
use crate::config::with_file;
use agent_os_contracts::sha256_hex;
use agent_os_policy_dsl::{check, render};
use agent_os_policy_engine::{CedarPolicyEngine, PolicyConfig};
use std::io;
use std::path::{Path, PathBuf};

pub(crate) struct PolicyFile {
    path: Option<PathBuf>,
    /// The configured policy without the file.
    base: PolicyConfig,
}

impl PolicyFile {
    pub fn new(config: &Config) -> io::Result<Self> {
        let mut base = config.policy.clone();
        let mut path = None;
        if let Some((file, before)) = &config.policy_source {
            before.clone_into(&mut base.extra_policies);
            // A link stays one when the file is replaced.
            path = Some(file.canonicalize()?);
        }
        Ok(Self { path, base })
    }

    /// Without a file there is nowhere to save, but something to try.
    pub fn path(&self) -> &Path {
        self.path.as_deref().unwrap_or(Path::new("new.policy"))
    }

    pub fn can_save(&self) -> bool {
        self.path.is_some()
    }

    pub fn read(&self) -> io::Result<String> {
        self.path.as_ref().map_or(Ok(String::new()), std::fs::read_to_string)
    }

    /// The configured policy with `text` in the file's place. The error says
    /// what is wrong with it, one `line:column: message` per line if it is in
    /// the policy language.
    pub fn with(&self, text: &str) -> Result<PolicyConfig, String> {
        let mut config = self.base.clone();
        config.extra_policies = with_file(&config.extra_policies, self.path(), text)?;
        CedarPolicyEngine::new(config.clone()).map_err(|e| e.to_string())?;
        Ok(config)
    }

    /// Mistakes and warnings in `text`, one per line.
    pub fn findings(&self, text: &str) -> String {
        match self.with(text) {
            Err(mistakes) => mistakes,
            Ok(_) if self.path().extension().is_some_and(|e| e == "policy") => {
                render(text, &check(text).1)
            }
            Ok(_) => String::new(),
        }
    }

    /// `replaces` is the digest of what the author started from.
    pub fn is_current(&self, replaces: &str) -> io::Result<bool> {
        Ok(sha256_hex(self.read()?) == replaces)
    }

    pub fn save(&self, text: &str) -> io::Result<()> {
        let missing = || io::Error::new(io::ErrorKind::NotFound, "there is no policy file");
        let path = self.path.as_ref().ok_or_else(missing)?;
        let folder = path.parent().ok_or_else(missing)?;
        let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(missing)?;
        write_whole(folder, name, text)
    }
}
