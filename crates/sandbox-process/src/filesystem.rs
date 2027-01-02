//! The file system a sandboxed program sees: an empty root with only what was
//! granted mounted into it, and Landlock rules that say the same again.

use crate::proxy::INNER_SOCKET;
use crate::stage::{Step, step};
use agent_os_contracts::SandboxSpec;
use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, LandlockStatus, NetPort, Ruleset,
    RulesetAttr, RulesetCreatedAttr, Scope, path_beneath_rules,
};
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::unistd::{chdir, getgid, getuid, pivot_root};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

/// System directories programs are loaded from. Always read-only.
const SYSTEM: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32"];
/// Loader cache and public certificates. Nothing else of `/etc` is visible.
const SYSTEM_FILES: &[&str] = &[
    "/etc/alternatives",
    "/etc/ld.so.cache",
    "/etc/localtime",
    "/etc/pki/ca-trust",
    "/etc/pki/tls/certs",
    "/etc/ssl/certs",
];
const DEVICES: &[&str] = &["null", "zero", "full", "random", "urandom"];
/// Directories with private, empty, writable contents.
pub(crate) const SCRATCH: &[&str] = &["/tmp", "/dev/shm"];

/// While the root is being built, the host is here and the new root there.
const HOST: &str = "/host";
const ROOT: &str = "/root";

fn inside(base: &str, path: &Path) -> PathBuf {
    Path::new(base).join(path.strip_prefix("/").unwrap_or(path))
}

fn mount_tmpfs(target: &Path, options: &str) -> Step<()> {
    fs::create_dir_all(target).map_err(|e| format!("create {}: {e}", target.display()))?;
    let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
    step("mount a private tmpfs", mount(Some("tmpfs"), target, Some("tmpfs"), flags, Some(options)))
}

fn bind(source: &Path, target: &Path) -> Step<()> {
    let what = format!("bind {}", target.display());
    if step(&what, fs::metadata(source))?.is_dir() {
        step(&what, fs::create_dir_all(target))?;
    } else if !target.exists() {
        step(&what, target.parent().map_or(Ok(()), fs::create_dir_all))?;
        step(&what, fs::write(target, ""))?;
    }
    let flags = MsFlags::MS_BIND | MsFlags::MS_REC;
    step(&what, mount(Some(source), target, None::<&str>, flags, None::<&str>))
}

/// Replaces the root of this mount namespace. Must run as process 1 of a new
/// pid namespace, because it mounts that namespace's `/proc`.
pub(crate) fn build_root(spec: &SandboxSpec, proxy_socket: Option<&Path>) -> Step<()> {
    let none = None::<&str>;
    let private = MsFlags::MS_REC | MsFlags::MS_PRIVATE;
    step("detach mounts from the host", mount(none, "/", none, private, none))?;
    // The staging area hides `/tmp` only until it becomes the root itself.
    mount_tmpfs(Path::new("/tmp"), "mode=0755")?;
    step("enter the staging area", chdir("/tmp"))?;
    step("create the staging area", fs::create_dir("host"))?;
    step("switch to the staging area", pivot_root(".", "host"))?;
    step("enter the staging area", chdir("/"))?;

    let root = Path::new(ROOT);
    mount_tmpfs(root, "mode=0755,size=1m")?;
    mount_tmpfs(&root.join("dev"), "mode=0755,size=1m")?;
    for device in DEVICES {
        let device = Path::new("/dev").join(device);
        bind(&inside(HOST, &device), &inside(ROOT, &device))?;
    }
    for (name, target) in [("fd", ""), ("stdin", "/0"), ("stdout", "/1"), ("stderr", "/2")] {
        let link = root.join("dev").join(name);
        step("link /dev", symlink(format!("/proc/self/fd{target}"), link))?;
    }
    let size = format!("mode=1777,size={}", spec.limits.memory_bytes);
    for path in SCRATCH {
        mount_tmpfs(&inside(ROOT, Path::new(path)), &size)?;
    }
    let proc = root.join("proc");
    step("create /proc", fs::create_dir(&proc))?;
    let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC | MsFlags::MS_RDONLY;
    step("mount /proc", mount(Some("proc"), &proc, Some("proc"), flags, none))?;

    let mut binds: Vec<(&Path, bool)> = Vec::new();
    for path in SYSTEM.iter().chain(SYSTEM_FILES).map(Path::new) {
        let (source, target) = (inside(HOST, path), inside(ROOT, path));
        match fs::symlink_metadata(&source) {
            Ok(found) if found.is_symlink() => {
                let to = step("read a link", fs::read_link(&source))?;
                step("create a directory", target.parent().map_or(Ok(()), fs::create_dir_all))?;
                step("copy a link", symlink(to, &target))?;
            }
            Ok(_) => {
                bind(&source, &target)?;
                binds.push((path, false));
            }
            Err(_) => {}
        }
    }
    write_identity(root)?;
    if let Some(socket) = proxy_socket {
        bind(&inside(HOST, socket), &inside(ROOT, Path::new(INNER_SOCKET)))?;
    }

    let read_only = spec.read_only_paths.iter().map(|p| (p.as_path(), false));
    let mut granted: Vec<_> =
        read_only.chain(spec.writable_paths.iter().map(|p| (p.as_path(), true))).collect();
    // Parents first, so that the more specific grant ends up on top.
    granted.sort_by_key(|(path, _)| path.components().count());
    for (path, writable) in granted {
        let source = inside(HOST, path);
        has_no_links(path)?;
        bind(&source, &inside(ROOT, path))?;
        binds.push((path, writable));
    }
    restrict_mounts(&binds)?;

    step("enter the new root", chdir(ROOT))?;
    step("switch to the new root", pivot_root(".", "."))?;
    step("detach the host", umount2(".", MntFlags::MNT_DETACH))?;
    step("enter the new root", chdir("/"))?;
    for path in ["/", "/dev"] {
        let flags = MsFlags::MS_REMOUNT
            | MsFlags::MS_BIND
            | MsFlags::MS_RDONLY
            | MsFlags::MS_NOSUID
            | MsFlags::MS_NODEV;
        step("make the root read-only", mount(none, path, none, flags, none))?;
    }
    Ok(())
}

/// A link in a granted path could lead somewhere that was not granted.
fn has_no_links(path: &Path) -> Step<()> {
    for part in path.ancestors() {
        let found = fs::symlink_metadata(inside(HOST, part))
            .map_err(|e| format!("grant {}: {e}", path.display()))?;
        if found.is_symlink() {
            return Err(format!(
                "grant {}: {} is a symbolic link; name its target instead",
                path.display(),
                part.display()
            ));
        }
    }
    Ok(())
}

/// Users the program can look itself up in.
fn write_identity(root: &Path) -> Step<()> {
    let (uid, gid) = (getuid(), getgid());
    let etc = root.join("etc");
    step("create /etc", fs::create_dir_all(&etc))?;
    for (name, text) in [
        ("passwd", format!("sandbox:x:{uid}:{gid}:sandbox:/tmp:/bin/sh\n")),
        ("group", format!("sandbox:x:{gid}:\n")),
        ("hosts", "127.0.0.1 localhost\n".to_owned()),
    ] {
        step("write /etc", fs::write(etc.join(name), text))?;
    }
    Ok(())
}

/// Mounts below a bind mount keep their own flags, so each one is restricted
/// on its own: read-only unless inside a writable grant, and never with
/// devices or set-user-id programs.
fn restrict_mounts(binds: &[(&Path, bool)]) -> Step<()> {
    let table = step(
        "read the mount table",
        fs::read_to_string(inside(HOST, Path::new("/proc/self/mountinfo"))),
    )?;
    for line in table.lines() {
        let mut fields = line.split(' ').skip(4);
        let (Some(target), Some(options)) = (fields.next(), fields.next()) else {
            return Err("read the mount table: unexpected line".into());
        };
        let target = PathBuf::from(unescape(target));
        let Ok(path) = target.strip_prefix(ROOT) else { continue };
        let path = Path::new("/").join(path);
        // The most specific grant decides.
        let grant = binds
            .iter()
            .filter(|(bind, _)| path.starts_with(bind))
            .max_by_key(|(bind, _)| bind.components().count());
        let Some((_, writable)) = grant else { continue };
        let mut flags =
            MsFlags::MS_REMOUNT | MsFlags::MS_BIND | MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
        if !writable {
            flags |= MsFlags::MS_RDONLY;
        }
        // The kernel refuses to clear flags the host had set.
        for option in options.split(',') {
            flags |= match option {
                "ro" => MsFlags::MS_RDONLY,
                "noexec" => MsFlags::MS_NOEXEC,
                "noatime" => MsFlags::MS_NOATIME,
                "nodiratime" => MsFlags::MS_NODIRATIME,
                "relatime" => MsFlags::MS_RELATIME,
                _ => MsFlags::empty(),
            };
        }
        let none = None::<&str>;
        step(
            &format!("restrict the mount {}", path.display()),
            mount(none, &target, none, flags, none),
        )?;
    }
    Ok(())
}

/// The mount table writes spaces and similar characters as `\040`.
fn unescape(field: &str) -> String {
    let mut out = Vec::new();
    let mut rest = field.as_bytes();
    while let Some((first, tail)) = rest.split_first() {
        let code = (*first == b'\\')
            .then(|| std::str::from_utf8(tail.get(..3)?).ok())
            .flatten()
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        out.push(code.unwrap_or(*first));
        rest = if code.is_some() { tail.get(3..).unwrap_or_default() } else { tail };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What every program may read, whatever its spec says.
pub(crate) fn system<'a>() -> impl Iterator<Item = &'a Path> {
    SYSTEM.iter().chain(SYSTEM_FILES).chain(&["/etc", "/proc", "/run"]).map(Path::new)
}

/// Everything that may be read, in the sandbox's own file system.
pub(crate) fn readable(spec: &SandboxSpec) -> Vec<&Path> {
    system().chain(spec.read_only_paths.iter().map(PathBuf::as_path)).collect()
}

/// Everything that may be written as well.
pub(crate) fn writable(spec: &SandboxSpec) -> Vec<&Path> {
    let scratch = SCRATCH.iter().map(Path::new);
    spec.writable_paths.iter().map(PathBuf::as_path).chain(scratch).collect()
}

/// Applies the file rules to this thread and everything it starts, and returns
/// the Landlock version in use. File access is required; what later versions
/// add (truncation, TCP ports, signals) is used where the kernel has it, as
/// the namespaces already enforce it.
pub(crate) fn restrict_access(spec: &SandboxSpec, proxy_port: Option<u16>) -> Step<i32> {
    let latest = ABI::V6;
    let apply = || -> Result<_, landlock::RulesetError> {
        let mut rules = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(ABI::V1))?
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(AccessFs::from_all(latest))?
            .handle_access(AccessNet::from_all(latest))?
            .scope(Scope::from_all(latest))?
            .create()?;
        rules = rules
            .add_rules(path_beneath_rules(readable(spec), AccessFs::from_read(latest)))?
            .add_rules(path_beneath_rules(writable(spec), AccessFs::from_all(latest)))?
            .add_rules(path_beneath_rules(
                ["/dev"],
                AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::WriteFile | AccessFs::IoctlDev,
            ))?;
        if let Some(port) = proxy_port {
            rules = rules.add_rule(NetPort::new(port, AccessNet::ConnectTcp))?;
        }
        rules.restrict_self()
    };
    let status = step("apply Landlock", apply())?;
    match status.landlock {
        LandlockStatus::Available { effective_abi, .. } if status.no_new_privs => {
            Ok(effective_abi as i32)
        }
        other => Err(format!("apply Landlock: {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::unescape;

    #[test]
    fn mount_points_are_unescaped() {
        assert_eq!(unescape(r"/a\040b\134c"), r"/a b\c");
        assert_eq!(unescape(r"/plain\"), r"/plain\");
        assert_eq!(unescape("/über\\011x"), "/über\tx");
    }
}
