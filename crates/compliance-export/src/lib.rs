//! Compliance bundles: a folder with everything an outsider needs to check what
//! was decided, by whom and under which policies, without the gateway.
//!
//! The manifest is signed by the approver, the logs by their own keys. All that
//! is not a log is derived from the logs, and derived again to verify it.

mod siem;

use agent_os_audit_log::{
    LogReader, SigningKey, Stored, VerifyError, VerifyingKey, parse_receipts, verify_log,
};
use agent_os_contracts::{ContractVersion, DecisionRecord, EventKind, sha256_hex};
use ed25519_dalek::{Signature, Signer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{DirBuilder, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

const DOMAIN: &[u8] = b"agent-os/compliance-bundle/v1\n";
/// Changes with everything that is derived from the logs.
const FORMAT: u32 = 1;
const MANIFEST: &str = "manifest.json";
const SIGNATURE: &str = "manifest.json.sig";
const CEF: &str = "events.cef";
const ECS: &str = "events.ndjson";
const INSTRUCTIONS: &str = "VERIFY.md";
/// The gateway's log, and the approver's.
const LOGS: [&str; 2] = ["audit.log", "control.log"];
const RECEIPTS: &str = ".anchors";

#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("{0}: {1}")]
    Log(&'static str, VerifyError),
    #[error("the manifest is not signed by this approver")]
    BadSignature,
    #[error("the manifest cannot be read: {0}")]
    Manifest(#[from] serde_json::Error),
    #[error("the bundle has format {0}, and this program reads {FORMAT}")]
    Format(u32),
    #[error("{0} is not part of the bundle")]
    Extra(String),
    #[error("{0} is missing")]
    Missing(String),
    #[error("{0} was changed")]
    Changed(String),
    #[error("the manifest does not say what the logs say")]
    Summary,
}

/// What a log holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogSummary {
    pub file: String,
    pub events: u64,
    pub checkpoints: usize,
    pub head_hash: String,
    pub merkle_root: String,
    pub first_ms: Option<u64>,
    pub last_ms: Option<u64>,
}

/// A policy that decisions were made under.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySummary {
    pub decisions: u64,
    pub first_ms: u64,
    pub last_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contents {
    pub logs: Vec<LogSummary>,
    /// By the digest of the policy bundle.
    pub policies: BTreeMap<String, PolicySummary>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub contract_version: ContractVersion,
    pub created_ms: u64,
    pub created_by: String,
    pub contents: Contents,
    /// Every other file, with its SHA-256.
    pub files: BTreeMap<String, String>,
}

fn at(path: &Path) -> impl FnOnce(io::Error) -> BundleError {
    let path = path.to_owned();
    move |source| BundleError::Io { path, source }
}

fn digest_of(path: &Path) -> Result<String, BundleError> {
    let mut hash = Sha256::new();
    let mut file = File::open(path).map_err(at(path))?;
    io::copy(&mut file, &mut hash).map_err(at(path))?;
    Ok(hex::encode(hash.finalize()))
}

/// Verifies the logs in `folder`, and writes their events to `cef` and `ecs`.
fn read_logs(
    folder: &Path,
    keys: [&VerifyingKey; 2],
    cef: &mut impl Write,
    ecs: &mut impl Write,
) -> Result<Contents, BundleError> {
    let mut contents = Contents { logs: Vec::new(), policies: BTreeMap::new() };
    for (name, key) in LOGS.into_iter().zip(keys) {
        let path = folder.join(name);
        let mut times = None;
        let mut written = Ok(());
        // Also refuses what follows the last signed event.
        verify_log(&path, key, &[]).map_err(|e| BundleError::Log(name, e))?;
        let report = LogReader::new(&path, *key).read_new(|record| {
            let now = record.event.timestamp_ms;
            times = Some((times.map_or(now, |(first, _)| first), now));
            if record.event.kind == EventKind::Decision {
                if let Ok(made) = serde_json::from_str::<DecisionRecord>(record.payload.get()) {
                    let policy = contents
                        .policies
                        .entry(made.decision.policy_digest)
                        .or_insert(PolicySummary { decisions: 0, first_ms: now, last_ms: now });
                    policy.decisions += 1;
                    policy.last_ms = now;
                }
            }
            if written.is_ok() {
                written = siem::write(name, record, cef, ecs);
            }
        });
        let report = report.map_err(|e| BundleError::Log(name, e))?;
        written.map_err(at(folder))?;
        contents.logs.push(LogSummary {
            file: name.to_owned(),
            events: report.events,
            checkpoints: report.checkpoints,
            head_hash: report.head_hash,
            merkle_root: report.merkle_root,
            first_ms: times.map(|(first, _)| first),
            last_ms: times.map(|(_, last)| last),
        });
    }
    Ok(contents)
}

fn part_of(log: &Path, part: &str) -> PathBuf {
    let mut name = log.as_os_str().to_owned();
    name.push(part);
    name.into()
}

/// Copies the receipts of a log that was copied before. In a log in use there
/// can be some by now for checkpoints that came after the copy. Any other whose
/// checkpoint is gone stays, so that the copy does not verify either.
fn copy_receipts(from: &Path, to: &Path) -> Result<(), VerifyError> {
    let read = |path: PathBuf| match std::fs::read_to_string(&path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(VerifyError::Io { path, source }),
    };
    let Some(text) = read(part_of(from, RECEIPTS))? else { return Ok(()) };
    let checkpoints = |log| -> Result<BTreeSet<String>, VerifyError> {
        let text = read(part_of(log, ".checkpoints"))?.unwrap_or_default();
        Ok(text.lines().map(sha256_hex).collect())
    };
    let (copied, current) = (checkpoints(to)?, checkpoints(from)?);
    let mut kept = String::new();
    for (receipt, line) in parse_receipts(&text)?.iter().zip(text.split_inclusive('\n')) {
        let id = &receipt.checkpoint;
        if copied.contains(id) || !current.contains(id) {
            kept.push_str(line);
        }
    }
    let path = part_of(to, RECEIPTS);
    File::create_new(&path)
        .and_then(|mut file| file.write_all(kept.as_bytes()))
        .map_err(|source| VerifyError::Io { path, source })
}

/// Copies a log that may be in use, up to its last signed event.
fn copy_log(from: &Path, to: &Path, key: &VerifyingKey) -> Result<(), VerifyError> {
    let copy = || {
        // In the reverse of the order they are written, so that a log in use
        // never looks shorter than its seals.
        match File::open(part_of(from, ".checkpoints")) {
            // A short log has no checkpoints yet.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            file => _ = io::copy(&mut file?, &mut File::create_new(part_of(to, ".checkpoints"))?)?,
        }
        let stored = Stored::open(from)?;
        File::create_new(part_of(to, ".head"))?.write_all(stored.head.as_bytes())?;
        io::copy(&mut stored.read_from(0)?, &mut File::create_new(to)?)
    };
    copy().map_err(|source| VerifyError::Io { path: from.to_owned(), source })?;
    copy_receipts(from, to)?;
    match verify_log(to, key, &[]) {
        Err(VerifyError::UnsealedTail(bytes)) => {
            let cut = || {
                let copy = File::options().write(true).open(to)?;
                copy.set_len(copy.metadata()?.len().saturating_sub(bytes))
            };
            cut().map_err(|source| VerifyError::Io { path: to.to_owned(), source })
        }
        other => other.map(|_| ()),
    }
}

/// Writes a bundle into the new folder `folder`. `log` is the gateway's log and
/// `control` the approver's, which has to be signed with `key`.
pub fn create(
    folder: &Path,
    log: &Path,
    log_key: &VerifyingKey,
    control: &Path,
    key: &SigningKey,
    name: &str,
    now_ms: u64,
) -> Result<Manifest, BundleError> {
    let approver = key.verifying_key();
    let keys = [log_key, &approver];
    let mut builder = DirBuilder::new();
    // The logs are confidential.
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(folder).map_err(at(folder))?;
    for ((from, name), key) in [log, control].into_iter().zip(LOGS).zip(keys) {
        copy_log(from, &folder.join(name), key).map_err(|e| BundleError::Log(name, e))?;
    }
    let [cef_path, ecs_path] = [CEF, ECS].map(|name| folder.join(name));
    let mut cef = BufWriter::new(File::create_new(&cef_path).map_err(at(&cef_path))?);
    let mut ecs = BufWriter::new(File::create_new(&ecs_path).map_err(at(&ecs_path))?);
    let contents = read_logs(folder, keys, &mut cef, &mut ecs)?;
    cef.flush().map_err(at(&cef_path))?;
    ecs.flush().map_err(at(&ecs_path))?;
    let write = |name: &str, text: &[u8]| {
        let path = folder.join(name);
        File::create_new(&path).and_then(|mut file| file.write_all(text)).map_err(at(&path))
    };
    write(INSTRUCTIONS, include_bytes!("VERIFY.md"))?;

    let mut files = BTreeMap::new();
    for name in names(folder)? {
        let digest = digest_of(&folder.join(&name))?;
        files.insert(name, digest);
    }
    let manifest = Manifest {
        format: FORMAT,
        contract_version: ContractVersion::CURRENT,
        created_ms: now_ms,
        created_by: name.to_owned(),
        contents,
        files,
    };
    let text = format!("{}\n", serde_json::to_string_pretty(&manifest)?);
    let signature = key.sign(&[DOMAIN, text.as_bytes()].concat());
    write(MANIFEST, text.as_bytes())?;
    write(SIGNATURE, format!("{}\n", hex::encode(signature.to_bytes())).as_bytes())?;
    Ok(manifest)
}

/// The files in a bundle. Anything else, such as a link, does not belong there.
fn names(folder: &Path) -> Result<Vec<String>, BundleError> {
    let mut names = Vec::new();
    for entry in folder.read_dir().map_err(at(folder))? {
        let entry = entry.map_err(at(folder))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !entry.file_type().map_err(at(folder))?.is_file() {
            return Err(BundleError::Extra(name));
        }
        names.push(name);
    }
    Ok(names)
}

/// Checks a bundle with nothing but the two public keys. They must not come
/// from whoever handed over the bundle.
pub fn verify(
    folder: &Path,
    approver: &VerifyingKey,
    log_key: &VerifyingKey,
) -> Result<Manifest, BundleError> {
    let read = |name: &str| {
        let path = folder.join(name);
        std::fs::read(&path).map_err(at(&path))
    };
    let mut names = names(folder)?;
    let text = read(MANIFEST)?;
    let signature = hex::decode(read(SIGNATURE)?.trim_ascii()).ok();
    signature
        .and_then(|bytes| Signature::from_slice(&bytes).ok())
        .and_then(|s| approver.verify_strict(&[DOMAIN, &text].concat(), &s).ok())
        .ok_or(BundleError::BadSignature)?;

    #[derive(Deserialize)]
    struct Format {
        format: u32,
    }
    let Format { format } = serde_json::from_slice(&text)?;
    if format != FORMAT {
        return Err(BundleError::Format(format));
    }
    let manifest: Manifest = serde_json::from_slice(&text)?;
    names.retain(|name| name != MANIFEST && name != SIGNATURE);
    if let Some(name) = names.iter().find(|name| !manifest.files.contains_key(*name)) {
        return Err(BundleError::Extra(name.clone()));
    }
    for (name, digest) in &manifest.files {
        if !names.contains(name) {
            return Err(BundleError::Missing(name.clone()));
        }
        if digest_of(&folder.join(name))? != *digest {
            return Err(BundleError::Changed(name.clone()));
        }
    }
    let (mut cef, mut ecs) = (Sha256::new(), Sha256::new());
    if read_logs(folder, [log_key, approver], &mut cef, &mut ecs)? != manifest.contents {
        return Err(BundleError::Summary);
    }
    for (name, hash) in [(CEF, cef), (ECS, ecs)] {
        if manifest.files.get(name) != Some(&hex::encode(hash.finalize())) {
            return Err(BundleError::Changed(name.to_owned()));
        }
    }
    Ok(manifest)
}
