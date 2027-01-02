use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

/// `major.minor` contract version. Values can only be obtained through
/// [`ContractVersion::CURRENT`] or by parsing, and parsing rejects any major
/// version this build does not understand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ContractVersion {
    major: u16,
    minor: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VersionError {
    #[error("malformed contract version {0:?}")]
    Malformed(String),
    #[error("unsupported contract major version {0} (this program speaks {current})", current = ContractVersion::CURRENT)]
    UnsupportedMajor(u16),
}

impl ContractVersion {
    pub const CURRENT: Self = Self { major: 1, minor: 10 };
}

impl FromStr for ContractVersion {
    type Err = VersionError;

    fn from_str(text: &str) -> Result<Self, VersionError> {
        let malformed = || VersionError::Malformed(text.to_owned());
        let (major, minor) = text.split_once('.').ok_or_else(malformed)?;
        let number = |part: &str| {
            part.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| part.parse().ok())
                .flatten()
                .ok_or_else(malformed)
        };
        let version = Self { major: number(major)?, minor: number(minor)? };
        if version.major != Self::CURRENT.major {
            return Err(VersionError::UnsupportedMajor(version.major));
        }
        Ok(version)
    }
}

impl fmt::Display for ContractVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

impl TryFrom<String> for ContractVersion {
    type Error = VersionError;

    fn try_from(text: String) -> Result<Self, VersionError> {
        text.parse()
    }
}

impl From<ContractVersion> for String {
    fn from(version: ContractVersion) -> Self {
        version.to_string()
    }
}
