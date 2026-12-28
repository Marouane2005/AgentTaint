use ed25519_dalek::{SigningKey, VerifyingKey};
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("{0} does not hold a 32-byte hex key")]
    Malformed(PathBuf),
    #[error("no randomness available: {0}")]
    Random(getrandom::Error),
}

/// Writes `<name>.key` (owner-readable only) and `<name>.pub`. Refuses to
/// replace existing files.
pub fn generate_key_pair(dir: &Path, name: &str) -> Result<VerifyingKey, KeyError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(KeyError::Random)?;
    let key = SigningKey::from_bytes(&seed);
    write_new(&dir.join(format!("{name}.key")), &seed, 0o600)?;
    write_new(&dir.join(format!("{name}.pub")), key.verifying_key().as_bytes(), 0o644)?;
    Ok(key.verifying_key())
}

fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(), KeyError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    #[cfg(not(unix))]
    let _ = mode;
    options
        .open(path)
        .and_then(|mut file| writeln!(file, "{}", hex::encode(bytes)))
        .map_err(|source| KeyError::Io { path: path.to_owned(), source })
}

fn read(path: &Path) -> Result<[u8; 32], KeyError> {
    let text = std::fs::read_to_string(path)
        .map_err(|source| KeyError::Io { path: path.to_owned(), source })?;
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(text.trim(), &mut bytes)
        .map_err(|_| KeyError::Malformed(path.to_owned()))?;
    Ok(bytes)
}

pub fn read_signing_key(path: &Path) -> Result<SigningKey, KeyError> {
    Ok(SigningKey::from_bytes(&read(path)?))
}

pub fn read_verifying_key(path: &Path) -> Result<VerifyingKey, KeyError> {
    VerifyingKey::from_bytes(&read(path)?).map_err(|_| KeyError::Malformed(path.to_owned()))
}
