//! Rules of a policy inside a running sandbox: loads them, one version after
//! the other, and follows the file they come from.

use crate::programs::PREFIX;
use agent_os_contracts::sha256_hex;
use agent_os_policy_backend_ebpf::{KernelRules, Placement, compile_source};
use aya::maps::lpm_trie::Key;
use aya::maps::{Array, LpmTrie, MapData};
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::error::Error;
use std::fs::{self, File, Metadata};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const LOOK_EVERY: Duration = Duration::from_millis(100);

/// The rules that the kernel follows from now on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LoadedPolicy {
    pub agent_id: String,
    pub session_id: String,
    /// Counts up from 1 in every sandbox.
    pub version: u64,
    /// Digest of the file, as `sha256sum` prints it.
    pub sha256: String,
    /// Every rule of the policy: where the kernel enforces it, and why not.
    pub rules: Vec<Placement>,
}

/// A change that was not taken over.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RefusedPolicy {
    pub agent_id: String,
    pub session_id: String,
    pub reason: String,
    /// The version that still holds.
    pub version: u64,
}

/// The map keys of one version, without the slot.
type Keys = Vec<Vec<u8>>;

/// The maps with the rules of one sandbox.
pub(crate) struct Rules {
    entries: LpmTrie<MapData, [u8; PREFIX], u32>,
    classes: Array<MapData, u8>,
    active: Array<MapData, u8>,
    version: u64,
    /// The two newest versions, with the slots they are in.
    kept: VecDeque<(u8, Keys)>,
    /// Which rules a denial can mean. A late one may be from an older version.
    names: HashMap<u8, (u64, Vec<String>)>,
}

impl Rules {
    /// Starts with version 0, which has no rules. The sandbox is tried out with
    /// it; the program only starts once there is a version 1.
    pub fn new(
        entries: LpmTrie<MapData, [u8; PREFIX], u32>,
        classes: Array<MapData, u8>,
        active: Array<MapData, u8>,
    ) -> Result<Self, Box<dyn Error>> {
        let (kept, names) = (VecDeque::new(), HashMap::new());
        let mut rules = Self { entries, classes, active, version: 0, kept, names };
        rules.write(slot_of(0)?, &KernelRules::default())?;
        rules.activate(slot_of(0)?)?;
        Ok(rules)
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    /// The name of a rule, and the version it was in.
    pub fn name(&self, slot: u32, rule: u32) -> Option<(String, u64)> {
        let (version, names) = self.names.get(&u8::try_from(slot).ok()?)?;
        let name = names.get(usize::try_from(rule).ok()?.checked_sub(1)?)?;
        Some((name.clone(), *version))
    }

    /// Replaces the rules in one step. A program sees the old ones or the new
    /// ones, and the old ones stay if this fails.
    pub fn replace(&mut self, rules: &KernelRules) -> Result<u64, Box<dyn Error>> {
        let version = self.version + 1;
        let slot = slot_of(version)?;
        // Before the first denial that can mean them.
        self.names.insert(slot, (version, rules.names.clone()));
        if let Err(e) = self.write(slot, rules).and_then(|()| self.activate(slot)) {
            // The next version gets this slot. What is left over in it could
            // answer for a rule of that one.
            self.remove(slot, rules.entries.keys());
            return Err(e);
        }
        self.version = version;
        self.kept.push_back((slot, rules.entries.keys().cloned().collect()));
        // An action that is being decided right now may still use the version
        // before this one, but none before that: see `overtaken` in the
        // programs.
        while self.kept.len() > 2 {
            if let Some((slot, keys)) = self.kept.pop_front() {
                self.remove(slot, keys.iter());
            }
        }
        Ok(version)
    }

    fn write(&mut self, slot: u8, rules: &KernelRules) -> Result<(), Box<dyn Error>> {
        for (key, rule) in &rules.entries {
            self.entries.insert(&in_slot(slot, key)?, rule, 0)?;
        }
        Ok(self.classes.set(slot.into(), rules.classes(), 0)?)
    }

    fn activate(&mut self, slot: u8) -> Result<(), Box<dyn Error>> {
        self.active.set(0, slot, 0)?;
        // What the kernel says, not what was meant.
        if self.active.get(&0, 0).ok() == Some(slot) {
            return Ok(());
        }
        let _ = self.active.set(0, 0, 0);
        Err("the kernel does not follow them; it now refuses whatever a rule could be about".into())
    }

    /// Nobody reads them any more. The kernel refuses this only for keys that
    /// are not there, as after a version that was not written to the end.
    fn remove<'a>(&mut self, slot: u8, keys: impl Iterator<Item = &'a Vec<u8>>) {
        for key in keys.filter_map(|key| in_slot(slot, key).ok()) {
            let _ = self.entries.remove(&key);
        }
    }
}

/// 0 is no slot: the kernel refuses everything then.
fn slot_of(version: u64) -> Result<u8, std::num::TryFromIntError> {
    u8::try_from((version + 254) % 255 + 1)
}

/// `struct question` in `sandbox.bpf.c`.
fn in_slot(slot: u8, key: &[u8]) -> Result<Key<[u8; PREFIX]>, String> {
    let mut data = [0; PREFIX];
    let (first, rest) = data.split_at_mut(1);
    first.fill(slot);
    rest.get_mut(..key.len()).ok_or("a key is too long")?.copy_from_slice(key);
    Ok(Key::new((key.len() as u32 + 1) * 8, data))
}

/// The file that the rules come from. Only a new file under the same name
/// counts: one that is being written could be read half finished, with only
/// some of its rules.
pub(crate) struct PolicyFile {
    path: PathBuf,
    agent: String,
    /// The last one that was read. Open, so that no other file gets its number.
    _read: File,
    was_read: Seen,
    /// What was there at the last look, if anything.
    seen: Option<Seen>,
    looked: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Seen {
    file: (u64, u64),
    changed: (i64, i64),
    size: u64,
}

impl From<&Metadata> for Seen {
    fn from(of: &Metadata) -> Self {
        Self { file: (of.dev(), of.ino()), changed: (of.mtime(), of.mtime_nsec()), size: of.size() }
    }
}

/// Compiled rules and the digest of the file.
pub(crate) type Compiled = (KernelRules, String);

impl PolicyFile {
    pub fn open(path: &Path, agent: &str) -> Result<(Self, Compiled), String> {
        let (file, seen, source) = read(path)?;
        let compiled = compiled(&source, agent)?;
        let opened = Self {
            path: path.to_owned(),
            agent: agent.to_owned(),
            _read: file,
            was_read: seen,
            seen: Some(seen),
            looked: Instant::now(),
        };
        Ok((opened, compiled))
    }

    /// The new rules if there is a new file. Says once what is wrong with a
    /// change; the rules stay then.
    pub fn changed(&mut self) -> Option<Result<Compiled, String>> {
        if self.looked.elapsed() < LOOK_EVERY {
            return None;
        }
        self.looked = Instant::now();
        let there = fs::metadata(&self.path);
        let seen = there.as_ref().ok().map(Seen::from);
        if seen == self.seen {
            return None;
        }
        self.seen = seen;
        let name = self.path.display();
        match there {
            Err(e) => return Some(Err(format!("cannot read {name}: {e}"))),
            Ok(_) if seen == Some(self.was_read) => return None,
            Ok(_) if seen.is_some_and(|seen| seen.file == self.was_read.file) => {
                let what = "was changed in place; write another file and move it there";
                return Some(Err(format!("{name} {what}")));
            }
            Ok(_) => {}
        }
        Some(read(&self.path).and_then(|(file, seen, source)| {
            (self._read, self.was_read, self.seen) = (file, seen, Some(seen));
            compiled(&source, &self.agent)
        }))
    }
}

fn read(path: &Path) -> Result<(File, Seen, String), String> {
    let failed = |e: std::io::Error| format!("cannot read {}: {e}", path.display());
    let mut file = File::open(path).map_err(failed)?;
    let before = Seen::from(&file.metadata().map_err(failed)?);
    let mut source = String::new();
    file.read_to_string(&mut source).map_err(failed)?;
    if before != Seen::from(&file.metadata().map_err(failed)?) {
        return Err(format!("{} changed while it was read", path.display()));
    }
    Ok((file, before, source))
}

fn compiled(source: &str, agent: &str) -> Result<Compiled, String> {
    let rules = compile_source(source, agent)?;
    rules.paths.iter().try_for_each(|path| without_links(Path::new(path)))?;
    Ok((rules, sha256_hex(source)))
}

/// The kernel resolves links before it asks, so a rule for `/bin/sh` would never
/// match anything where that is a link.
fn without_links(path: &Path) -> Result<(), String> {
    for part in path.ancestors() {
        match fs::symlink_metadata(part) {
            // What is not there yet is no link.
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
            Err(e) => return Err(format!("cannot look at {}: {e}", part.display())),
            Ok(_) => {
                let name = part.display();
                return match fs::canonicalize(part) {
                    Ok(real) if real == part => Ok(()),
                    Ok(real) => Err(format!(
                        "{name} leads to {}, and only that name counts in the kernel; use it in \
                         the policy",
                        real.display()
                    )),
                    Err(e) => Err(format!("{name} leads to nothing that can be compared: {e}")),
                };
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: &str = "block x when operation is file_open and path is \"/srv/x\";";

    fn changed(file: &mut PolicyFile) -> Option<Result<Compiled, String>> {
        file.looked = Instant::now().checked_sub(LOOK_EVERY).unwrap();
        file.changed()
    }

    #[test]
    fn only_a_whole_new_file_is_a_new_version() {
        let folder = tempfile::tempdir().unwrap();
        let (path, next) = (folder.path().join("a.policy"), folder.path().join("next"));
        fs::write(&path, RULE).unwrap();
        let (mut file, (rules, digest)) = PolicyFile::open(&path, "a").unwrap();
        assert_eq!((rules.names, digest), (vec!["x".to_owned()], sha256_hex(RULE)));
        assert_eq!(changed(&mut file), None);

        // Half of it would be a policy, too, with fewer rules.
        fs::write(&path, "").unwrap();
        assert!(changed(&mut file).unwrap().unwrap_err().contains("changed in place"));
        assert_eq!(changed(&mut file), None);

        for (source, expected) in [("block y;", Ok(vec!["y".to_owned()])), ("block", Err("1:6:"))] {
            fs::write(&next, source).unwrap();
            fs::rename(&next, &path).unwrap();
            match (changed(&mut file).unwrap(), expected) {
                (Ok((rules, _)), Ok(names)) => assert_eq!(rules.names, names),
                (Err(reason), Err(expected)) => assert!(reason.starts_with(expected), "{reason}"),
                other => panic!("{other:?}"),
            }
            assert_eq!(changed(&mut file), None);
        }
        // The same file again is no change, and a missing one takes nothing away.
        fs::rename(&path, &next).unwrap();
        assert!(changed(&mut file).unwrap().unwrap_err().contains("cannot read"));
        assert_eq!(changed(&mut file), None);
        fs::rename(&next, &path).unwrap();
        assert_eq!(changed(&mut file), None);
    }

    #[test]
    fn invariant_02_a_path_that_leads_over_a_link_is_refused() {
        let folder = tempfile::tempdir().unwrap();
        let real = folder.path().canonicalize().unwrap();
        std::os::unix::fs::symlink(&real, real.join("link")).unwrap();
        let rule = |path: &str| {
            let path = real.join(path);
            compiled(&format!("block x when operation is file_open and path is {path:?};"), "a")
        };
        // It can get a target later.
        std::os::unix::fs::symlink("nothing", real.join("broken")).unwrap();
        fs::write(real.join("file"), "").unwrap();
        for path in ["file", "file/below", "not/there"] {
            assert!(rule(path).is_ok(), "{path}");
        }
        for path in ["link", "link/file", "link/not/there", "broken", "broken/file"] {
            assert!(rule(path).unwrap_err().contains("leads to"), "{path}");
        }
        // A rule that the kernel does not enforce can name anything.
        let left = format!("block x when influenced and path is {:?};", real.join("link"));
        assert!(compiled(&left, "a").is_ok());
    }

    #[test]
    fn a_key_starts_with_its_slot() {
        assert_eq!([0, 1, 2, 255, 256].map(|v| slot_of(v).unwrap()), [255, 1, 2, 255, 1]);
        let key = in_slot(7, b"\x01/srv/").unwrap();
        assert_eq!((key.prefix_len(), &key.data()[..8]), (56, b"\x07\x01/srv/\0".as_slice()));
        assert!(in_slot(1, &[0; PREFIX - 1]).is_ok() && in_slot(1, &[0; PREFIX]).is_err());
    }
}
