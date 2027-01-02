//! Asks about every file before the program gets it.
//!
//! Two things hold together. A second set of Landlock rules takes the granted
//! folders away from the program, so that the kernel refuses whatever it tries
//! there on its own. And seccomp hands the calls that open, create, rename or
//! remove something to process 1. For a file in a granted folder, it asks the
//! gateway, does the work itself and gives the program the open file.
//!
//! So the order of events cannot be used against it. Process 1 resolves a path
//! once, asks about the file it found, and opens that one. Everything else it
//! lets go on: if the program exchanged the path meanwhile, or no answer ever
//! comes, the kernel still says no.
//!
//! The gateway keeps where the content of files came from, and takes an access
//! that it allowed for done. So what would fail is not asked about, and if the
//! old content stays where it was said to be replaced, everything ends.

#![allow(non_upper_case_globals)] // The names of system calls.

use crate::filesystem::{SCRATCH, system};
use crate::stage::{Step, step};
use agent_os_contracts::{ContractVersion, FileAccess, SandboxSpec, sha256_of_file};
use agent_os_seccomp_notify::{Call, Listener, hand_over};
use landlock::{
    ABI, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetCreatedAttr,
    RulesetStatus, path_beneath_rules,
};
use libc::*;
use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, RenameFlags, ResolveFlags, Stat, StatxFlags, accessat,
    fchmod, fstat, ftruncate, linkat, mkdirat, openat, openat2, readlinkat, renameat_with, statat,
    statx, symlinkat, unlinkat,
};
use rustix::io::Errno;
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, apply_filter,
};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// Threads of process 1 that this takes: the one that answers, and one that
/// starts the program.
pub(crate) const THREADS: u64 = 2;
/// The gateway decides within milliseconds. One that takes longer than this is
/// gone.
const ANSWER_LIMIT: Duration = Duration::from_secs(30);

/// Turns on that every access to a granted file is asked about.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Mediation {
    /// Unix socket of whoever decides. It speaks [`FileAccess`].
    pub socket: PathBuf,
    /// Folders below the read-only grants with programs. They are read and
    /// started like those of the system, without asking.
    pub programs: Vec<PathBuf>,
}

/// Calls that name a file to open or change. `fchmodat` and its like are not
/// among them: they change no content.
const HANDED_OVER: &[c_long] = &[
    SYS_openat,
    SYS_openat2,
    SYS_truncate,
    SYS_mkdirat,
    SYS_mknodat,
    SYS_unlinkat,
    SYS_renameat,
    SYS_renameat2,
    SYS_linkat,
    SYS_symlinkat,
    SYS_readlinkat,
];
#[cfg(target_arch = "x86_64")]
const HANDED_OVER_HERE: &[c_long] = &[
    SYS_open,
    SYS_creat,
    SYS_mkdir,
    SYS_mknod,
    SYS_unlink,
    SYS_rmdir,
    SYS_rename,
    SYS_link,
    SYS_symlink,
    SYS_readlink,
];
#[cfg(not(target_arch = "x86_64"))]
const HANDED_OVER_HERE: &[c_long] = &[];

/// Other ways to pass on content or names, which nobody would follow: extended
/// attributes, watching a folder, and sockets that have a file.
const REFUSED: &[c_long] = &[
    SYS_getxattr,
    SYS_lgetxattr,
    SYS_fgetxattr,
    SYS_listxattr,
    SYS_llistxattr,
    SYS_flistxattr,
    SYS_setxattr,
    SYS_lsetxattr,
    SYS_fsetxattr,
    SYS_removexattr,
    SYS_lremovexattr,
    SYS_fremovexattr,
    SYS_inotify_init1,
    #[cfg(target_arch = "x86_64")]
    SYS_inotify_init,
];

impl Mediation {
    /// Landlock can only add rights to a folder below, never take them away. A
    /// grant inside of what every program may use would stay open.
    pub(crate) fn check_layout(&self, spec: &SandboxSpec) -> Step<()> {
        let open: Vec<_> = system().chain(SCRATCH.iter().map(Path::new)).collect();
        for path in spec.read_only_paths.iter().chain(&spec.writable_paths) {
            if let Some(own) = open.iter().find(|own| path.starts_with(own)) {
                return Err(format!(
                    "ask about files in {}: every program may use {}",
                    path.display(),
                    own.display()
                ));
            }
        }
        for programs in &self.programs {
            let overlaps = |w: &PathBuf| programs.starts_with(w) || w.starts_with(programs);
            if !spec.read_only_paths.iter().any(|granted| programs.starts_with(granted))
                || spec.writable_paths.iter().any(overlaps)
            {
                return Err(format!(
                    "start programs of {}: it is not in a read-only path, or a program could change it",
                    programs.display()
                ));
            }
        }
        Ok(())
    }

    /// Reaches whoever decides, and makes sure that it understands.
    pub(crate) fn connect(&self) -> Step<Gateway> {
        let connect = || -> std::io::Result<_> {
            let stream = UnixStream::connect(&self.socket)?;
            stream.set_read_timeout(Some(ANSWER_LIMIT))?;
            stream.set_write_timeout(Some(ANSWER_LIMIT))?;
            Ok(BufReader::new(stream))
        };
        let mut gateway = Gateway(step("reach the gateway", connect())?);
        let _: ContractVersion = gateway.exchange(&ContractVersion::CURRENT)?;
        Ok(gateway)
    }

    /// Takes the granted folders away from this thread and what it starts, and
    /// hands its calls over.
    pub(crate) fn seclude(&self) -> Step<Listener> {
        let all = AccessFs::from_all(ABI::V3);
        let readable = system().chain(self.programs.iter().map(PathBuf::as_path));
        let apply = || -> Result<_, landlock::RulesetError> {
            Ruleset::default()
                // Older versions do not know of `truncate`.
                .set_compatibility(CompatLevel::HardRequirement)
                .handle_access(all)?
                .create()?
                .add_rules(path_beneath_rules(readable, AccessFs::from_read(ABI::V3)))?
                .add_rules(path_beneath_rules(SCRATCH, all))?
                .add_rules(path_beneath_rules(
                    ["/dev"],
                    AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::WriteFile,
                ))?
                .restrict_self()
        };
        let status = step("take the granted files away", apply())?;
        if status.ruleset != RulesetStatus::FullyEnforced {
            return Err("take the granted files away: Landlock does so only in part".into());
        }
        let build = || -> Result<BpfProgram, seccompiler::BackendError> {
            let unix = SeccompCondition::new(
                0,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Eq,
                AF_UNIX as u64,
            )?;
            let mut rules: std::collections::BTreeMap<_, _> =
                REFUSED.iter().map(|call| (*call, Vec::new())).collect();
            rules.insert(SYS_socket, vec![SeccompRule::new(vec![unix])?]);
            SeccompFilter::new(
                rules,
                SeccompAction::Allow,
                SeccompAction::Errno(EOPNOTSUPP as u32),
                crate::seccomp::ARCHITECTURE,
            )?
            .try_into()
        };
        let filter = step("build the filter for files", build())?;
        step("apply the filter for files", apply_filter(&filter))?;
        let calls: Vec<_> = HANDED_OVER.iter().chain(HANDED_OVER_HERE).copied().collect();
        step("hand over calls about files", hand_over(&calls))
    }
}

/// The connection to whoever decides.
pub(crate) struct Gateway(BufReader<UnixStream>);

impl Gateway {
    fn exchange<T: for<'a> Deserialize<'a>>(&mut self, question: &impl Serialize) -> Step<T> {
        let mut answer = String::new();
        let question = step("ask the gateway", serde_json::to_string(question))? + "\n";
        step("ask the gateway", self.0.get_mut().write_all(question.as_bytes()))?;
        step("hear from the gateway", self.0.read_line(&mut answer))?;
        step("hear from the gateway", serde_json::from_str(&answer))
    }
}

/// What becomes of a call.
enum Answer {
    /// The kernel carries it out, with nothing but what the program may do on
    /// its own.
    Proceed,
    Done,
    Fail(Errno),
    Give(OwnedFd),
}

impl From<Errno> for Answer {
    fn from(error: Errno) -> Self {
        Self::Fail(error)
    }
}

impl From<Result<(), Errno>> for Answer {
    fn from(done: Result<(), Errno>) -> Self {
        done.map_or_else(Self::Fail, |()| Self::Done)
    }
}

impl From<Result<OwnedFd, Errno>> for Answer {
    fn from(opened: Result<OwnedFd, Errno>) -> Self {
        opened.map_or_else(Self::Fail, Self::Give)
    }
}

/// `Err` ends everything: without answers the program must not go on.
type Handled = Step<Answer>;

/// A name in a folder that is asked about. Nothing has to be there.
struct Entry {
    folder: OwnedFd,
    name: PathBuf,
    path: String,
}

/// Answers the calls of the program. Never returns without an error.
pub(crate) struct Supervisor {
    listener: Listener,
    gateway: Gateway,
    granted: Vec<PathBuf>,
    programs: Vec<PathBuf>,
}

impl Supervisor {
    pub fn new(
        listener: Listener,
        gateway: Gateway,
        spec: &SandboxSpec,
        mediation: &Mediation,
    ) -> Self {
        let granted = spec.read_only_paths.iter().chain(&spec.writable_paths).cloned().collect();
        Self { listener, gateway, granted, programs: mediation.programs.clone() }
    }

    pub fn serve(&mut self) -> Step<()> {
        loop {
            let Some(call) = step("wait for a call", self.listener.receive())? else { continue };
            let done = match self.handle(&call)? {
                Answer::Proceed => self.listener.proceed(&call),
                Answer::Done => self.listener.finish(&call, Ok(())),
                Answer::Fail(error) => self.listener.finish(&call, Err(error.raw_os_error())),
                Answer::Give(file) => {
                    let flags = open_flags(&call);
                    self.listener.give(&call, file.as_fd(), flags & O_CLOEXEC != 0)
                }
            };
            step("answer a call", done)?;
        }
    }

    fn handle(&mut self, call: &Call) -> Handled {
        let [a, b, c, d, e, _] = call.arguments;
        // The kernel takes the lower half of these.
        let (here, dir, mode) = (AT_FDCWD, a as c_int, |mode: u64| mode as u32);
        match call.number {
            SYS_openat => self.open(call, dir, b, mode(d)),
            // Programs take the older call then.
            SYS_openat2 => Ok(Errno::NOSYS.into()),
            SYS_truncate => self.truncate(call, a, b),
            SYS_mkdirat => self.make_folder(call, dir, b, mode(c)),
            SYS_mknodat => self.make_file(call, dir, b, mode(c)),
            SYS_unlinkat => self.remove(call, dir, b, c as c_int & AT_REMOVEDIR != 0),
            SYS_renameat => self.rename(call, (dir, b), (c as c_int, d), 0),
            SYS_renameat2 => self.rename(call, (dir, b), (c as c_int, d), e as u32),
            SYS_linkat => self.link(call, (dir, b), (c as c_int, d), e as c_int),
            SYS_symlinkat => self.make_link(call, a, b as c_int, c),
            SYS_readlinkat => self.read_link(call, dir, b),
            #[cfg(target_arch = "x86_64")]
            number => match number {
                SYS_open => self.open(call, here, a, mode(c)),
                SYS_creat => self.open(call, here, a, mode(b)),
                SYS_mkdir => self.make_folder(call, here, a, mode(b)),
                SYS_mknod => self.make_file(call, here, a, mode(b)),
                SYS_unlink => self.remove(call, here, a, false),
                SYS_rmdir => self.remove(call, here, a, true),
                SYS_rename => self.rename(call, (here, a), (here, b), 0),
                SYS_link => self.link(call, (here, a), (here, b), 0),
                SYS_symlink => self.make_link(call, a, here, b),
                SYS_readlink => self.read_link(call, here, a),
                _ => Ok(Errno::NOSYS.into()),
            },
            #[cfg(not(target_arch = "x86_64"))]
            _ => {
                let _ = here;
                Ok(Errno::NOSYS.into())
            }
        }
    }

    fn ask(&mut self, access: &FileAccess) -> Step<bool> {
        self.gateway.exchange(access)
    }

    fn open(&mut self, call: &Call, dir: c_int, path: u64, mode: u32) -> Handled {
        let flags = open_flags(call);
        // Without access to the content, there is nothing to decide.
        if flags & O_PATH != 0 {
            return Ok(Answer::Proceed);
        }
        let Some((base, path)) = self.place(call, dir, path) else { return Ok(Answer::Proceed) };
        let nofollow = if flags & O_NOFOLLOW != 0 { OFlags::NOFOLLOW } else { OFlags::empty() };
        let found = match find(&base, &path, nofollow) {
            Ok(found) => found,
            Err(Errno::NOENT) if flags & O_CREAT != 0 => {
                return self.create(call, &base, &path, flags, mode);
            }
            Err(_) => return Ok(Answer::Proceed),
        };
        let path = match self.asked_about(&found) {
            Ok(Some(path)) => path,
            Ok(None) => return Ok(Answer::Proceed),
            Err(error) => return Ok(error.into()),
        };
        // A file without a name, which could get one later.
        if flags & O_TMPFILE == O_TMPFILE {
            return Ok(Errno::OPNOTSUPP.into());
        }
        if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL {
            return Ok(Errno::EXIST.into());
        }
        let access = flags & O_ACCMODE;
        let empties = flags & O_TRUNC != 0;
        let writes = access != O_RDONLY || empties;
        match kind(&found) {
            Some(FileType::Directory) if !writes && flags & O_CREAT == 0 => {
                if !self.ask(&FileAccess::Read { path, sha256: None })? {
                    return Ok(Errno::ACCESS.into());
                }
            }
            Some(FileType::RegularFile) if flags & O_DIRECTORY == 0 => {
                // What is cut off at once is neither read nor kept.
                let sha256 = if empties { None } else { digest(&found) };
                let old = empties.then(|| open_again(&found, OFlags::WRONLY)).transpose();
                let old = match old {
                    Ok(old) => old,
                    Err(error) => return Ok(error.into()),
                };
                if access != O_WRONLY && !empties {
                    let read = FileAccess::Read { path: path.clone(), sha256: sha256.clone() };
                    if !self.ask(&read)? {
                        return Ok(Errno::ACCESS.into());
                    }
                }
                let write = FileAccess::Write { path, sha256, emptied: empties };
                if writes && !self.ask(&write)? {
                    return Ok(Errno::ACCESS.into());
                }
                if let Some(old) = old {
                    step("empty a file", ftruncate(old, 0))?;
                }
            }
            // The kernel has the right error for these.
            Some(FileType::Directory | FileType::RegularFile | FileType::Symlink) => {
                return Ok(Answer::Proceed);
            }
            // Pipes, sockets and devices lead to programs outside.
            _ => return Ok(Errno::ACCESS.into()),
        }
        let kept = O_ACCMODE
            | O_APPEND
            | O_DIRECT
            | O_DIRECTORY
            | O_LARGEFILE
            | O_NOATIME
            | O_NONBLOCK
            | O_SYNC;
        Ok(open_again(&found, OFlags::from_bits_retain((flags & kept) as u32)).into())
    }

    fn create(
        &mut self,
        call: &Call,
        base: &OwnedFd,
        path: &Path,
        flags: c_int,
        mode: u32,
    ) -> Handled {
        let entry = match self.entry(base, path) {
            Ok(Some(entry)) if !path.as_os_str().as_bytes().ends_with(b"/") => entry,
            Ok(_) => return Ok(Answer::Proceed),
            Err(error) => return Ok(error.into()),
        };
        // Through a link that leads nowhere yet, which the question would not show.
        if entry.exists() {
            return Ok(Errno::ACCESS.into());
        }
        if !self.ask(&FileAccess::Create { path: entry.path.clone(), target: None })? {
            return Ok(Errno::ACCESS.into());
        }
        let kept = O_ACCMODE | O_APPEND | O_DIRECT | O_LARGEFILE | O_NONBLOCK | O_SYNC;
        let flags = OFlags::from_bits_retain((flags & kept) as u32);
        let created = new_file(&entry, flags, self.mode(call, mode));
        Ok(created.into())
    }

    fn truncate(&mut self, call: &Call, path: u64, length: u64) -> Handled {
        let Some((base, path)) = self.place(call, AT_FDCWD, path) else {
            return Ok(Answer::Proceed);
        };
        let Ok(found) = find(&base, &path, OFlags::empty()) else { return Ok(Answer::Proceed) };
        let path = match self.asked_about(&found) {
            Ok(Some(path)) if kind(&found) == Some(FileType::RegularFile) => path,
            Ok(_) => return Ok(Answer::Proceed),
            Err(error) => return Ok(error.into()),
        };
        let file = match open_again(&found, OFlags::WRONLY) {
            Ok(file) => file,
            Err(error) => return Ok(error.into()),
        };
        let emptied = length == 0;
        let sha256 = if emptied { None } else { digest(&found) };
        if !self.ask(&FileAccess::Write { path, sha256, emptied })? {
            return Ok(Errno::ACCESS.into());
        }
        let cut = ftruncate(file, length);
        if emptied {
            step("empty a file", cut)?;
        }
        Ok(cut.into())
    }

    fn make_folder(&mut self, call: &Call, dir: c_int, path: u64, mode: u32) -> Handled {
        self.make(call, (dir, path), None, |entry, umask| {
            let mode = Mode::from_raw_mode(mode & 0o1777 & !umask);
            mkdirat(&entry.folder, &entry.name, mode)
        })
    }

    fn make_file(&mut self, call: &Call, dir: c_int, path: u64, mode: u32) -> Handled {
        self.make(call, (dir, path), None, |entry, umask| {
            match mode & S_IFMT {
                0 | S_IFREG => new_file(entry, OFlags::WRONLY, Mode::from_raw_mode(mode & !umask)),
                // Outside, somebody could be at the other end.
                _ => Err(Errno::PERM),
            }
            .map(drop)
        })
    }

    fn make_link(&mut self, call: &Call, target: u64, dir: c_int, path: u64) -> Handled {
        let Some(target) = self.text(call, target) else { return Ok(Answer::Proceed) };
        self.make(call, (dir, path), Some(&target), |entry, _| {
            symlinkat(&target, &entry.folder, &entry.name)
        })
    }

    /// Something new that is not opened. `work` gets the umask of the program.
    fn make(
        &mut self,
        call: &Call,
        (dir, path): (c_int, u64),
        target: Option<&Path>,
        work: impl FnOnce(&Entry, u32) -> Result<(), Errno>,
    ) -> Handled {
        let entry = match self.entry_at(call, dir, path) {
            Ok(Some(entry)) if !entry.exists() => entry,
            Ok(_) => return Ok(Answer::Proceed),
            Err(error) => return Ok(error.into()),
        };
        // Where the link leads, as seen from its folder.
        let target = target.map(|target| {
            let folder = Path::new(&entry.path).parent().unwrap_or(Path::new("/"));
            plain(&folder.join(target)).into_os_string().into_string()
        });
        let Ok(target) = target.transpose() else { return Ok(Errno::ACCESS.into()) };
        if !self.ask(&FileAccess::Create { path: entry.path.clone(), target })? {
            return Ok(Errno::ACCESS.into());
        }
        Ok(work(&entry, self.umask(call)).into())
    }

    fn remove(&mut self, call: &Call, dir: c_int, path: u64, folder: bool) -> Handled {
        let entry = match self.entry_at(call, dir, path) {
            Ok(Some(entry)) if entry.exists() => entry,
            Ok(_) => return Ok(Answer::Proceed),
            Err(error) => return Ok(error.into()),
        };
        if !self.ask(&FileAccess::Remove { path: entry.path.clone() })? {
            return Ok(Errno::ACCESS.into());
        }
        let flags = if folder { AtFlags::REMOVEDIR } else { AtFlags::empty() };
        Ok(unlinkat(&entry.folder, &entry.name, flags).into())
    }

    fn rename(
        &mut self,
        call: &Call,
        (old_dir, old): (c_int, u64),
        (new_dir, new): (c_int, u64),
        flags: u32,
    ) -> Handled {
        let flags = RenameFlags::from_bits_retain(flags);
        let from = self.entry_at(call, old_dir, old);
        let to = self.entry_at(call, new_dir, new);
        let (from, to) = match (from, to) {
            (Ok(Some(from)), Ok(Some(to))) if from.exists() => (from, to),
            (Ok(None), Ok(None)) | (Ok(Some(_)), Ok(Some(_))) => return Ok(Answer::Proceed),
            (Err(error), _) | (_, Err(error)) => return Ok(error.into()),
            // Into or out of the granted folders. Programs copy then.
            _ => return Ok(Errno::XDEV.into()),
        };
        if !(flags & !RenameFlags::NOREPLACE).is_empty() {
            return Ok(Errno::INVAL.into());
        }
        let replaces = match can_rename(&from, &to, flags) {
            Ok(replaces) => replaces,
            Err(error) => return Ok(error.into()),
        };
        if !self.ask(&FileAccess::Rename { from: from.path.clone(), to: to.path.clone() })? {
            return Ok(Errno::ACCESS.into());
        }
        let renamed = renameat_with(&from.folder, &from.name, &to.folder, &to.name, flags);
        if replaces {
            step("replace a file", renamed)?;
        }
        Ok(renamed.into())
    }

    fn link(
        &mut self,
        call: &Call,
        (old_dir, old): (c_int, u64),
        (new_dir, new): (c_int, u64),
        flags: c_int,
    ) -> Handled {
        let Some((base, old)) = self.place(call, old_dir, old) else {
            return Ok(Answer::Proceed);
        };
        let follow = flags & AT_SYMLINK_FOLLOW != 0;
        let nofollow = if follow { OFlags::empty() } else { OFlags::NOFOLLOW };
        let Ok(found) = find(&base, &old, nofollow) else { return Ok(Answer::Proceed) };
        let (from, to) = match (self.asked_about(&found), self.entry_at(call, new_dir, new)) {
            (Ok(Some(from)), Ok(Some(to))) if !to.exists() => (from, to),
            (Ok(None), Ok(None)) | (Ok(Some(_)), Ok(Some(_))) => return Ok(Answer::Proceed),
            (Err(error), _) | (_, Err(error)) => return Ok(error.into()),
            _ => return Ok(Errno::XDEV.into()),
        };
        if kind(&found) != Some(FileType::RegularFile) {
            return Ok(Errno::PERM.into());
        }
        let access = FileAccess::Link { from, to: to.path.clone(), sha256: digest(&found) };
        if !self.ask(&access)? {
            return Ok(Errno::ACCESS.into());
        }
        let (folder, follow) = (&to.folder, AtFlags::SYMLINK_FOLLOW);
        Ok(linkat(CWD, name_of(&found), folder, &to.name, follow).into())
    }

    /// Landlock does not know of this call, so the kernel would not refuse it to
    /// a program that exchanges the path at the right moment. Such a program
    /// came from somewhere: what it was read from is recorded already.
    fn read_link(&mut self, call: &Call, dir: c_int, path: u64) -> Handled {
        let Some((base, path)) = self.place(call, dir, path) else { return Ok(Answer::Proceed) };
        let Ok(found) = find(&base, &path, OFlags::NOFOLLOW) else { return Ok(Answer::Proceed) };
        let path = match self.asked_about(&found) {
            Ok(Some(path)) if kind(&found) == Some(FileType::Symlink) => path,
            Ok(_) => return Ok(Answer::Proceed),
            Err(error) => return Ok(error.into()),
        };
        match self.ask(&FileAccess::Read { path, sha256: None })? {
            true => Ok(Answer::Proceed),
            false => Ok(Errno::ACCESS.into()),
        }
    }

    /// The path of the call at this address, and the folder it starts from.
    /// `None` if they cannot be read; the kernel then finds out as well.
    fn place(&self, call: &Call, dir: c_int, address: u64) -> Option<(OwnedFd, PathBuf)> {
        let path = self.text(call, address).filter(|path| !path.as_os_str().is_empty())?;
        let base = match dir {
            _ if path.is_absolute() => "/".to_owned(),
            AT_FDCWD => format!("/proc/{}/cwd", call.thread),
            dir => format!("/proc/{}/fd/{dir}", call.thread),
        };
        let base = openat(CWD, base, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).ok()?;
        self.listener.is_waiting(call).then_some((base, path))
    }

    fn text(&self, call: &Call, address: u64) -> Option<PathBuf> {
        let memory = File::open(format!("/proc/{}/mem", call.thread)).ok()?;
        let mut text = Vec::new();
        while text.len() < PATH_MAX as usize {
            let at = address.checked_add(text.len() as u64)?;
            // Up to the end of the page: the next one may not be there.
            let mut part = [0; 256];
            let length = part.len().min(256 - (at % 256) as usize);
            let read = memory.read_at(part.get_mut(..length)?, at).ok().filter(|n| *n > 0)?;
            let part = part.get(..read)?;
            let end = part.iter().position(|byte| *byte == 0);
            text.extend_from_slice(part.get(..end.unwrap_or(read))?);
            if end.is_some() {
                let text = std::ffi::OsString::from_vec(text);
                return self.listener.is_waiting(call).then(|| text.into());
            }
        }
        None
    }

    fn entry_at(&self, call: &Call, dir: c_int, path: u64) -> Result<Option<Entry>, Errno> {
        match self.place(call, dir, path) {
            Some((base, path)) => self.entry(&base, &path),
            None => Ok(None),
        }
    }

    /// `None` if it is not one that is asked about.
    fn entry(&self, base: &OwnedFd, path: &Path) -> Result<Option<Entry>, Errno> {
        let whole = path.as_os_str().as_bytes();
        let end = whole.iter().rposition(|byte| *byte != b'/').map_or(0, |last| last + 1);
        let whole = whole.get(..end).unwrap_or_default();
        let start = whole.iter().rposition(|byte| *byte == b'/').map_or(0, |slash| slash + 1);
        let (folder, name) = whole.split_at(start);
        if matches!(name, b"" | b"." | b"..") {
            return Ok(None);
        }
        let folder = if folder.is_empty() { b"." } else { folder };
        let folder = Path::new(OsStr::from_bytes(folder));
        let Ok(folder) = find(base, folder, OFlags::DIRECTORY) else { return Ok(None) };
        let name = PathBuf::from(OsStr::from_bytes(name));
        let path = readlinkat(CWD, name_of(&folder), Vec::new())?;
        let path = Path::new(OsStr::from_bytes(path.as_bytes())).join(&name);
        Ok(self.decided_on(&path)?.map(|path| Entry { folder, name, path }))
    }

    /// Where a file is, if it is one that is asked about.
    fn asked_about(&self, file: &OwnedFd) -> Result<Option<String>, Errno> {
        let path = readlinkat(CWD, name_of(file), Vec::new())?;
        match self.decided_on(Path::new(OsStr::from_bytes(path.as_bytes())))? {
            // It was removed since, and the name says so.
            Some(_) if fstat(file)?.st_nlink == 0 => Err(Errno::NOENT),
            path => Ok(path),
        }
    }

    fn decided_on(&self, path: &Path) -> Result<Option<String>, Errno> {
        let within = |folders: &[PathBuf]| folders.iter().any(|folder| path.starts_with(folder));
        if !within(&self.granted) || within(&self.programs) {
            return Ok(None);
        }
        // The question is text.
        path.to_str().map(|path| Some(path.to_owned())).ok_or(Errno::ACCESS)
    }

    fn mode(&self, call: &Call, mode: u32) -> Mode {
        Mode::from_raw_mode(mode & 0o777 & !self.umask(call))
    }

    fn umask(&self, call: &Call) -> u32 {
        let status = std::fs::read_to_string(format!("/proc/{}/status", call.thread));
        let status = status.unwrap_or_default();
        let umask = status.lines().find_map(|line| line.strip_prefix("Umask:"));
        umask.and_then(|umask| u32::from_str_radix(umask.trim(), 8).ok()).unwrap_or(0o077)
    }
}

impl Entry {
    fn exists(&self) -> bool {
        self.kind().is_some()
    }

    fn kind(&self) -> Option<FileType> {
        let found = statat(&self.folder, &self.name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
        Some(FileType::from_raw_mode(found.st_mode))
    }
}

/// Finds out without changing anything whether the kernel will rename this, and
/// whether something is replaced.
fn can_rename(from: &Entry, to: &Entry, flags: RenameFlags) -> Result<bool, Errno> {
    let mount = |entry: &Entry| {
        statx(&entry.folder, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID).map(|s| s.stx_mnt_id)
    };
    if mount(from)? != mount(to)? {
        return Err(Errno::XDEV);
    }
    for entry in [from, to] {
        accessat(CWD, name_of(&entry.folder), rustix::fs::Access::WRITE_OK, AtFlags::empty())?;
    }
    let is_folder = from.kind() == Some(FileType::Directory);
    if is_folder && from.path != to.path && Path::new(&to.path).starts_with(&from.path) {
        return Err(Errno::INVAL);
    }
    match to.kind() {
        None => return Ok(false),
        Some(_) if flags.contains(RenameFlags::NOREPLACE) => return Err(Errno::EXIST),
        Some(FileType::Directory) if !is_folder => return Err(Errno::ISDIR),
        Some(FileType::Directory) if from.path != to.path => {
            let folder = openat(&to.folder, &to.name, FOLDER, Mode::empty())?;
            let mut inside = std::fs::read_dir(name_of(&folder)).map_err(|_| Errno::ACCESS)?;
            if inside.next().is_some() {
                return Err(Errno::NOTEMPTY);
            }
        }
        Some(FileType::Directory) => {}
        Some(_) if is_folder => return Err(Errno::NOTDIR),
        Some(_) => {}
    }
    Ok(true)
}

/// The flags of a call that opens a file.
fn open_flags(call: &Call) -> c_int {
    let [_, b, c, ..] = call.arguments;
    #[cfg(target_arch = "x86_64")]
    match call.number {
        SYS_open => return b as c_int,
        SYS_creat => return O_CREAT | O_WRONLY | O_TRUNC,
        _ => {}
    }
    let _ = b;
    c as c_int
}

const FOLDER: OFlags =
    OFlags::PATH.union(OFlags::DIRECTORY).union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);

/// Finds a file without opening it. Links in `/proc` lead to what the program
/// has open, or to what this process has, and are not followed.
fn find(base: &OwnedFd, path: &Path, flags: OFlags) -> Result<OwnedFd, Errno> {
    let flags = flags | OFlags::PATH | OFlags::CLOEXEC;
    openat2(base, path, flags, Mode::empty(), ResolveFlags::NO_MAGICLINKS)
}

/// Leads to exactly this file, whatever its path leads to by now.
fn name_of(file: &OwnedFd) -> String {
    format!("/proc/self/fd/{}", file.as_raw_fd())
}

fn open_again(file: &OwnedFd, flags: OFlags) -> Result<OwnedFd, Errno> {
    openat(CWD, name_of(file), flags | OFlags::CLOEXEC | OFlags::NOCTTY, Mode::empty())
}

fn new_file(entry: &Entry, flags: OFlags, mode: Mode) -> Result<OwnedFd, Errno> {
    let flags = flags | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let file = openat(&entry.folder, &entry.name, flags, mode)?;
    // The umask of this process is not the one of the program.
    fchmod(&file, mode)?;
    Ok(file)
}

fn kind(file: &OwnedFd) -> Option<FileType> {
    fstat(file).ok().map(|Stat { st_mode, .. }| FileType::from_raw_mode(st_mode))
}

/// `None` for a file that cannot be read or is too large. It counts as
/// untrusted then.
fn digest(file: &OwnedFd) -> Option<String> {
    let file = open_again(file, OFlags::RDONLY).ok()?;
    sha256_of_file(File::from(file), FileAccess::MAX_BYTES).ok().flatten()
}

/// The path without `.` and `..`, by name only.
fn plain(path: &Path) -> PathBuf {
    let mut plain = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => _ = plain.pop(),
            Component::CurDir => {}
            part => plain.push(part),
        }
    }
    plain
}
