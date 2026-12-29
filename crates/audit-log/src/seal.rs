use agent_os_contracts::{ContractVersion, sha256_hex};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

const DOMAIN: &str = "agent-os/audit-seal/v1\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SealKind {
    /// The current end of the log. Part of the signed text, so a checkpoint
    /// cannot be passed off as a head to hide a truncation.
    Head,
    Checkpoint,
}

/// Reads one line that has exactly one spelling, so that edits which parse to
/// the same value are caught as well.
pub(crate) fn one_spelling<T: Serialize + DeserializeOwned>(text: &str) -> Option<T> {
    let value: T = serde_json::from_str(text).ok()?;
    (serde_json::to_string(&value).ok()? == text).then_some(value)
}

/// A statement about the first `size` events of a log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seal {
    pub contract_version: ContractVersion,
    pub kind: SealKind,
    pub size: u64,
    /// Hash of the last event covered.
    pub head_hash: String,
    /// Merkle root over the hashes of the events covered.
    pub merkle_root: String,
    pub timestamp_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSeal {
    pub seal: Seal,
    pub signature: String,
}

impl SignedSeal {
    pub(crate) fn sign(seal: Seal, key: &SigningKey) -> serde_json::Result<Self> {
        let text = format!("{DOMAIN}{}", serde_json::to_string(&seal)?);
        Ok(Self { signature: hex::encode(key.sign(text.as_bytes()).to_bytes()), seal })
    }

    /// Reads a stored seal. Like events, a seal has exactly one spelling.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let seal: Self = one_spelling(text)?;
        (!seal.signature.bytes().any(|b| b.is_ascii_uppercase())).then_some(seal)
    }

    /// SHA-256 of the seal as it is stored. This is what receipts name.
    pub fn digest(&self) -> serde_json::Result<String> {
        Ok(sha256_hex(serde_json::to_string(self)?))
    }

    /// The seal, if it was signed by `key` for this purpose.
    pub(crate) fn open(&self, kind: SealKind, key: &VerifyingKey) -> Option<&Seal> {
        let text = format!("{DOMAIN}{}", serde_json::to_string(&self.seal).ok()?);
        let signature = Signature::from_slice(&hex::decode(&self.signature).ok()?).ok()?;
        key.verify_strict(text.as_bytes(), &signature).ok()?;
        (self.seal.kind == kind).then_some(&self.seal)
    }
}
