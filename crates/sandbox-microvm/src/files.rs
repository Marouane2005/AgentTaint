//! Carries granted files into the machine, and what a program did to them out
//! again.
//!
//! The machine has a copy, not the files. After the run the host gets a list
//! of what is there now, with the contents of what changed. That list comes
//! from a guest that may have been taken over, so it can only touch what the
//! spec made writable, and never through a symbolic link.

use crate::protocol::{read_line, write_line};
use agent_os_contracts::SandboxSpec;
use rustix::fs::{
    AtFlags, CWD, Gid, Mode, OFlags, ResolveFlags, Uid, chownat, fchmod, mkdirat, openat2,
    renameat, statat, symlinkat, unlinkat,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::ffi::OsString;
use std::fs::{self, File, Metadata};
use std::io::{self, BufRead, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

const MAX_ENTRIES: usize = 1_000_000;
const BENEATH: ResolveFlags =
    ResolveFlags::BENEATH.union(ResolveFlags::NO_SYMLINKS).union(ResolveFlags::NO_MAGICLINKS);

/// Names in a file system are bytes, and JSON has none.
mod raw {
    use super::*;

    pub fn serialize<S: serde::Serializer>(path: &Path, to: S) -> Result<S::Ok, S::Error> {
        to.serialize_str(&hex::encode(path.as_os_str().as_bytes()))
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(from: D) -> Result<PathBuf, D::Error> {
        let text = String::deserialize(from)?;
        let bytes = hex::decode(text).map_err(serde::de::Error::custom)?;
        Ok(OsString::from_vec(bytes).into())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Kind {
    Folder,
    Link {
        #[serde(with = "raw")]
        to: PathBuf,
    },
    /// Its contents follow after the list.
    File {
        size: u64,
        modified: Duration,
    },
    /// Still what the other side has.
    Unchanged,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    #[serde(with = "raw")]
    path: PathBuf,
    mode: u32,
    kind: Kind,
}

/// Which part of the granted files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Part {
    All,
    Writable,
}

/// Identifies one state of a file. Any change gives it another `ctime`, but the
/// kernel's clock ticks only every few milliseconds. A change right after
/// unpacking shows in the time of modification, which was set back then.
type Stamp = (u64, u64, [i64; 4]);
type Stamps = HashMap<PathBuf, Stamp>;

fn stamp(meta: &Metadata) -> Stamp {
    let times = [meta.ctime(), meta.ctime_nsec(), meta.mtime(), meta.mtime_nsec()];
    (meta.ino(), meta.len(), times)
}

/// The granted files of one spec, below `base`.
pub(crate) struct Granted {
    base: PathBuf,
    /// With whether it is writable, outer grants first.
    grants: Vec<(PathBuf, bool)>,
}

fn invalid(why: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.into())
}

fn at(path: &Path) -> impl Fn(io::Error) -> io::Error + '_ {
    move |e| io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

/// Where a grant is, as open folders that nobody can exchange.
struct Place {
    folder: OwnedFd,
    /// Set for a grant that is a single file in `folder`.
    file: Option<OsString>,
}

/// A path as its folder and the name in it.
struct Spot {
    folder: OwnedFd,
    name: OsString,
}

impl Granted {
    pub fn new(base: &Path, spec: &SandboxSpec) -> Self {
        let grants = |paths: &[PathBuf], writable| -> Vec<_> {
            paths.iter().map(|path| (path.clone(), writable)).collect()
        };
        let mut all = grants(&spec.read_only_paths, false);
        all.extend(grants(&spec.writable_paths, true));
        all.sort_by_key(|(path, _)| path.components().count());
        all.dedup();
        Self { base: base.to_owned(), grants: all }
    }

    fn inside(&self, path: &Path) -> PathBuf {
        self.base.join(path.strip_prefix("/").unwrap_or(path))
    }

    /// The most specific grant that covers a path.
    fn grant(&self, path: &Path) -> Option<&(PathBuf, bool)> {
        self.grants.iter().rev().find(|(grant, _)| path.starts_with(grant))
    }

    /// Everything in `part`, folders before what they hold. Sockets, pipes and
    /// devices are left out.
    fn list(&self, part: Part) -> io::Result<Vec<(PathBuf, Metadata)>> {
        let mut found = Vec::new();
        for (grant, writable) in &self.grants {
            if part == Part::Writable && !writable {
                continue;
            }
            // A link in the path could lead to what was not granted.
            for part in grant.ancestors() {
                let part = self.inside(part);
                if fs::symlink_metadata(&part).map_err(at(grant))?.is_symlink() {
                    let link = format!("{} is a symbolic link; name its target", part.display());
                    return Err(invalid(format!("{}: {link}", grant.display())));
                }
            }
            let mut left = vec![grant.clone()];
            while let Some(path) = left.pop() {
                let real = self.inside(&path);
                let meta = fs::symlink_metadata(&real).map_err(at(&path))?;
                if !(meta.is_dir() || meta.is_file() || meta.is_symlink()) {
                    continue;
                }
                if meta.is_dir() {
                    for child in fs::read_dir(&real).map_err(at(&path))? {
                        let child = path.join(child?.file_name());
                        // Another grant is listed on its own.
                        if !self.grants.iter().any(|(other, _)| *other == child) {
                            left.push(child);
                        }
                    }
                }
                found.push((path, meta));
                if found.len() > MAX_ENTRIES {
                    return Err(invalid(format!("more than {MAX_ENTRIES} files are granted")));
                }
            }
        }
        Ok(found)
    }

    /// Bytes in the granted files. Fails if one of the grants is not there.
    pub fn size(&self) -> io::Result<u64> {
        let files = self.list(Part::All)?;
        // Every file takes up whole pages.
        Ok(files.iter().map(|(_, meta)| meta.len().next_multiple_of(4096)).sum())
    }

    pub fn stamps(&self, part: Part) -> io::Result<Stamps> {
        Ok(self.list(part)?.iter().map(|(path, meta)| (path.clone(), stamp(meta))).collect())
    }

    fn places(&self) -> io::Result<HashMap<&Path, Place>> {
        let open = |grant: &Path| {
            let real = self.inside(grant);
            let is_folder = fs::symlink_metadata(&real).is_ok_and(|m| m.is_dir());
            let (folder, file) = match (is_folder, real.parent(), real.file_name()) {
                (false, Some(parent), Some(name)) => (parent, Some(name.to_owned())),
                _ => (real.as_path(), None),
            };
            let folder = openat2(
                CWD,
                folder,
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::NO_MAGICLINKS,
            )?;
            Ok(Place { folder, file })
        };
        self.grants
            .iter()
            .map(|(grant, _)| Ok((grant.as_path(), open(grant).map_err(at(grant))?)))
            .collect()
    }

    fn spot(&self, places: &HashMap<&Path, Place>, path: &Path) -> io::Result<Spot> {
        let (grant, _) = self.grant(path).ok_or_else(|| invalid("not granted"))?;
        let place = places.get(grant.as_path()).ok_or_else(|| invalid("not granted"))?;
        let below = path.strip_prefix(grant).map_err(|_| invalid("not granted"))?;
        let (folder, name) = match (&place.file, below.parent(), below.file_name()) {
            (Some(name), None, None) => (Path::new("."), name.as_os_str()),
            (None, Some(folder), Some(name)) => (folder, name),
            // The granted folder itself.
            (None, None, None) => (Path::new("."), ".".as_ref()),
            _ => return Err(invalid("a file has nothing below it")),
        };
        let folder = if folder.as_os_str().is_empty() { Path::new(".") } else { folder };
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let folder = openat2(&place.folder, folder, flags, Mode::empty(), BENEATH)?;
        Ok(Spot { folder, name: name.to_owned() })
    }

    /// Writes the list and the contents of everything that is not as in
    /// `known`. Returns what the list names.
    pub fn send(
        &self,
        part: Part,
        known: &Stamps,
        mut out: impl Write,
    ) -> io::Result<BTreeSet<PathBuf>> {
        let found = self.list(part)?;
        let places = self.places()?;
        let mut contents = Vec::new();
        for (path, meta) in &found {
            let kind = if meta.is_dir() {
                Kind::Folder
            } else if known.get(path) == Some(&stamp(meta)) {
                Kind::Unchanged
            } else if meta.is_symlink() {
                Kind::Link { to: fs::read_link(self.inside(path))? }
            } else {
                contents.push((path, meta.len()));
                let modified = meta.modified()?.duration_since(UNIX_EPOCH).unwrap_or_default();
                Kind::File { size: meta.len(), modified }
            };
            write_line(&mut out, &Some(Entry { path: path.clone(), mode: meta.mode(), kind }))?;
        }
        write_line(&mut out, &None::<Entry>)?;
        for (path, size) in contents {
            let spot = self.spot(&places, path).map_err(at(path))?;
            let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
            let file = openat2(&spot.folder, &spot.name, flags, Mode::empty(), BENEATH);
            let file = File::from(file.map_err(|e| at(path)(e.into()))?);
            if io::copy(&mut file.take(size), &mut out)? != size {
                return Err(invalid(format!("{} changed while it was read", path.display())));
            }
        }
        out.flush()?;
        Ok(found.into_iter().map(|(path, _)| path).collect())
    }

    /// Makes room for the grants, in a machine that has none of them.
    fn prepare(&self, entries: &[Entry]) -> io::Result<()> {
        for (grant, _) in &self.grants {
            let is_folder = entries.iter().any(|e| e.path == *grant && e.kind == Kind::Folder);
            let real = self.inside(grant);
            let folder = if is_folder { Some(real.as_path()) } else { real.parent() };
            folder.map_or(Ok(()), fs::create_dir_all).map_err(at(grant))?;
        }
        Ok(())
    }

    /// Unpacks everything into a fresh machine, for the user with these ids.
    pub fn unpack(&self, input: impl BufRead, owner: Option<(u32, u32)>) -> io::Result<()> {
        self.apply(input, Part::All, &BTreeSet::new(), u64::MAX, owner, true)
    }

    /// Makes the host's files what the machine says they are. `sent` are the
    /// ones it got: only those are removed if they are gone.
    pub fn take_back(
        &self,
        input: impl BufRead,
        sent: &BTreeSet<PathBuf>,
        max_bytes: u64,
    ) -> io::Result<()> {
        self.apply(input, Part::Writable, sent, max_bytes, None, false)
    }

    fn apply(
        &self,
        mut input: impl BufRead,
        part: Part,
        sent: &BTreeSet<PathBuf>,
        max_bytes: u64,
        owner: Option<(u32, u32)>,
        is_fresh: bool,
    ) -> io::Result<()> {
        let mut entries: Vec<Entry> = Vec::new();
        let mut bytes = 0u64;
        let mut present = BTreeSet::new();
        while let Some(entry) = read_line::<Option<Entry>>(&mut input)?
            .ok_or_else(|| invalid("the list of files has no end"))?
        {
            self.check(&entry, part, sent).map_err(at(&entry.path))?;
            if let Kind::File { size, .. } = entry.kind {
                bytes = bytes.saturating_add(size);
            }
            if bytes > max_bytes || entries.len() >= MAX_ENTRIES {
                return Err(invalid("more files than the machine can hold"));
            }
            present.insert(entry.path.clone());
            entries.push(entry);
        }
        if is_fresh {
            self.prepare(&entries)?;
        }
        let places = self.places()?;
        // What a folder held goes before the folder.
        for path in sent.iter().rev() {
            let writable = self.grant(path).is_some_and(|(grant, w)| *w && grant != path);
            if writable && !present.contains(path) {
                match self.spot(&places, path) {
                    Ok(spot) => remove(&spot)?,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(at(path)(e)),
                }
            }
        }
        for entry in &entries {
            let spot = self.spot(&places, &entry.path).map_err(at(&entry.path))?;
            // Only the file is granted, not a place for another one next to it.
            let in_place = !is_fresh && self.grants.iter().any(|(grant, _)| *grant == entry.path);
            place(&spot, entry, &mut input, in_place).map_err(at(&entry.path))?;
            if let Some((uid, gid)) = owner {
                let (uid, gid) = (Uid::from_raw(uid), Gid::from_raw(gid));
                let flags = AtFlags::SYMLINK_NOFOLLOW;
                chownat(&spot.folder, &spot.name, Some(uid), Some(gid), flags)?;
            }
        }
        // Last, because a folder can be closed to writing.
        for entry in entries.iter().rev().filter(|e| e.kind == Kind::Folder) {
            let spot = self.spot(&places, &entry.path).map_err(at(&entry.path))?;
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
            let folder = openat2(&spot.folder, &spot.name, flags, Mode::empty(), BENEATH)?;
            let mode = File::from(folder.try_clone()?).metadata()?.mode();
            if mode & 0o777 != entry.mode & 0o777 {
                fchmod(&folder, Mode::from_raw_mode(entry.mode & 0o777))?;
            }
        }
        Ok(())
    }

    fn check(&self, entry: &Entry, part: Part, sent: &BTreeSet<PathBuf>) -> io::Result<()> {
        let mut components = entry.path.components();
        let normal = components.next() == Some(Component::RootDir)
            && components.all(|c| matches!(c, Component::Normal(_)))
            && !entry.path.as_os_str().as_bytes().contains(&0);
        // `a//b` and `a/.` name the same as `a/b` and `a`.
        let rebuilt: PathBuf = entry.path.components().collect();
        if !normal || rebuilt.as_os_str() != entry.path.as_os_str() {
            return Err(invalid("not a normal path"));
        }
        match self.grant(&entry.path) {
            Some((_, writable)) if *writable || part == Part::All => {}
            _ => return Err(invalid("it is not granted for writing")),
        }
        if entry.kind == Kind::Unchanged && !sent.contains(&entry.path) {
            return Err(invalid("said to be unchanged, but it was never sent"));
        }
        Ok(())
    }
}

fn is_folder(spot: &Spot) -> io::Result<Option<bool>> {
    match statat(&spot.folder, &spot.name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(found) => Ok(Some(rustix::fs::FileType::from_raw_mode(found.st_mode).is_dir())),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Removes a file, or a folder if nothing is left in it.
fn remove(spot: &Spot) -> io::Result<()> {
    let flags = match is_folder(spot)? {
        None => return Ok(()),
        Some(true) => AtFlags::REMOVEDIR,
        Some(false) => AtFlags::empty(),
    };
    match unlinkat(&spot.folder, &spot.name, flags) {
        // Somebody else put something there meanwhile.
        Err(rustix::io::Errno::NOTEMPTY) => Ok(()),
        other => Ok(other?),
    }
}

/// Puts one entry in its place, with its contents from `input`.
fn place(spot: &Spot, entry: &Entry, input: &mut impl Read, in_place: bool) -> io::Result<()> {
    let existing = is_folder(spot)?;
    let mode = Mode::from_raw_mode(entry.mode & 0o777);
    match &entry.kind {
        Kind::Unchanged => Ok(()),
        Kind::Folder if existing == Some(true) => Ok(()),
        Kind::Folder => {
            remove(spot)?;
            // Closed to others, and open to this process until it is filled.
            Ok(mkdirat(&spot.folder, &spot.name, Mode::RWXU)?)
        }
        Kind::Link { to } => {
            remove(spot)?;
            Ok(symlinkat(to, &spot.folder, &spot.name)?)
        }
        Kind::File { size, .. } if in_place => {
            let flags = OFlags::WRONLY | OFlags::TRUNC | OFlags::CLOEXEC;
            let file = openat2(&spot.folder, &spot.name, flags, Mode::empty(), BENEATH)?;
            match io::copy(&mut input.take(*size), &mut File::from(file))? == *size {
                true => Ok(()),
                false => Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
        Kind::File { size, modified } => {
            if existing == Some(true) {
                remove(spot)?;
            }
            write_file(spot, mode, UNIX_EPOCH + *modified, input.take(*size), *size)
        }
    }
}

/// Never leaves half a file under its name.
fn write_file(
    spot: &Spot,
    mode: Mode,
    modified: std::time::SystemTime,
    mut contents: impl Read,
    size: u64,
) -> io::Result<()> {
    let mut number = [0; 8];
    getrandom::fill(&mut number).map_err(|e| io::Error::other(e.to_string()))?;
    let name = format!(".agenttaint-{}", hex::encode(number));
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
    let mut file = File::from(openat2(&spot.folder, &*name, flags, Mode::RUSR, BENEATH)?);
    let written = io::copy(&mut contents, &mut file).and_then(|copied| {
        if copied != size {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        fchmod(file.as_fd(), mode)?;
        file.set_modified(modified)?;
        Ok(renameat(&spot.folder, &*name, &spot.folder, &spot.name)?)
    });
    if written.is_err() {
        let _ = unlinkat(&spot.folder, &*name, AtFlags::empty());
    }
    written
}
