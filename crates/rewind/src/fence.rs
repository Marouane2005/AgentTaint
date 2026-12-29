//! The fence: which writer owns the journal now.
//!
//! The lock on the log keeps out a second writer on the same file. The fence
//! also stops a writer whose log was replaced or taken over: every write
//! checks that the epoch and token in the fence file are still its own, and
//! that the log's path still names the file it opened.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

use agent_os_contracts::sha256_hex;
use serde::{Deserialize, Serialize};

use crate::Refused;

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Lease {
    epoch: u64,
    token: String,
}

#[derive(Debug)]
pub struct Fence {
    log: PathBuf,
    file: PathBuf,
    lease: Lease,
    identity: (u64, u64),
}

fn failed(path: &Path, error: impl std::fmt::Display) -> Refused {
    Refused(format!("the fence {}: {error}", path.display()))
}

impl Fence {
    /// Takes the lease after every earlier one, in the log or in the fence
    /// file. The caller holds the lock on the log.
    pub fn take(log: &Path, logged_epoch: u64) -> Result<Self, Refused> {
        let mut name = log.as_os_str().to_owned();
        name.push(".fence");
        let file = PathBuf::from(name);
        let earlier = match read(&file) {
            Ok(lease) => lease.epoch,
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
            Err(error) => return Err(failed(&file, error)),
        };
        let mut token = [0; 32];
        getrandom::fill(&mut token).map_err(|error| failed(&file, error))?;
        let epoch = logged_epoch.max(earlier).checked_add(1);
        let epoch = epoch.ok_or_else(|| failed(&file, "there is no later epoch"))?;
        let lease = Lease { epoch, token: hex::encode(token) };
        write(&file, &lease).map_err(|error| failed(&file, error))?;
        let identity = identity(log).map_err(|error| failed(log, error))?;
        Ok(Self { log: log.into(), file, lease, identity })
    }

    pub fn epoch(&self) -> u64 {
        self.lease.epoch
    }

    /// Identifies the lease in the log without giving its token away.
    pub fn token_sha256(&self) -> String {
        sha256_hex(&self.lease.token)
    }

    /// Refuses a writer that no longer owns the journal.
    pub fn check(&self) -> Result<(), Refused> {
        let current = read(&self.file).map_err(|error| failed(&self.file, error))?;
        if current != self.lease {
            return Err(failed(&self.file, format!("lease {} took over", current.epoch)));
        }
        if identity(&self.log).map_err(|error| failed(&self.log, error))? != self.identity {
            return Err(failed(&self.log, "the log was replaced"));
        }
        Ok(())
    }
}

fn read(path: &Path) -> io::Result<Lease> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

/// Replaces the file in one step, so a crash leaves the old lease or the new.
fn write(path: &Path, lease: &Lease) -> io::Result<()> {
    let mut name = path.as_os_str().to_owned();
    name.push(".new");
    let fresh = PathBuf::from(name);
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.write(true).create(true).truncate(true).open(&fresh)?;
    file.write_all(&serde_json::to_vec(lease)?)?;
    file.sync_all()?;
    fs::rename(&fresh, path)?;
    let folder = path.parent().filter(|folder| !folder.as_os_str().is_empty());
    File::open(folder.unwrap_or(Path::new(".")))?.sync_all()
}

#[cfg(unix)]
fn identity(path: &Path) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::metadata(path)?;
    Ok((metadata.dev(), metadata.ino()))
}

/// Without inode numbers, only the lease is compared.
#[cfg(not(unix))]
fn identity(path: &Path) -> io::Result<(u64, u64)> {
    fs::metadata(path).map(|_| (0, 0))
}
