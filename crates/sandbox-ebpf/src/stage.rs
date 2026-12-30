//! What the helper program does inside the control group.

use nix::errno::Errno;
use nix::sys::prctl::{set_no_new_privs, set_pdeathsig};
use nix::sys::signal::Signal;
use nix::unistd::{Gid, Uid, getppid, setgroups, setresgid, setresuid};
use std::fs::{self, File};
use std::io::ErrorKind;
use std::net::{TcpStream, UdpSocket};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode};

/// First argument of the helper program when it starts itself.
pub const STAGE_ARGUMENT: &str = "--sandbox-stage";

/// `arguments` are the ones after [`STAGE_ARGUMENT`].
pub fn stage_main(arguments: &[String]) -> ExitCode {
    let result = match arguments {
        [stage, group, uid, gid, launcher, program, rest @ ..] if stage == "enter" => {
            enter(Path::new(group), [uid, gid, launcher], program, rest)
        }
        [stage, group] if stage == "try" => prove(Path::new(group)),
        _ => Err("not meant to be started by hand".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("agenttaint-sandbox-ebpf: {reason}");
            ExitCode::from(125)
        }
    }
}

/// Joins the group, gives up root and becomes `program`.
fn enter(group: &Path, ids: [&String; 3], program: &str, rest: &[String]) -> Result<(), String> {
    let [uid, gid, launcher] = ids.map(|id| id.parse::<u32>());
    let [uid, gid, launcher] =
        [uid, gid, launcher].map(|id| id.map_err(|e| format!("read the user: {e}")));
    let (uid, gid) = (Uid::from_raw(uid?), Gid::from_raw(gid?));
    let step = |what: &'static str| move |e: Errno| format!("{what}: {e}");
    fs::write(group.join("cgroup.procs"), "0").map_err(|e| format!("join the group: {e}"))?;
    setgroups(&[]).map_err(step("leave the groups of root"))?;
    setresgid(gid, gid, gid).map_err(step("change the group"))?;
    setresuid(uid, uid, uid).map_err(step("change the user"))?;
    // Without its launcher the programs are detached, so the sandbox must not
    // outlive it. Changing the user clears this, so it comes after.
    set_pdeathsig(Signal::SIGKILL).map_err(step("follow the launcher"))?;
    if u32::try_from(getppid().as_raw()) != Ok(launcher?) {
        return Err("follow the launcher: it is gone".into());
    }
    Err(format!("start {program}: {}", Command::new(program).args(rest).exec()))
}

/// Tries what the programs must refuse, in the group and as the user.
fn prove(group: &Path) -> Result<(), String> {
    // Never granted, and readable to everyone but for the programs.
    let file = group.join("cgroup.events");
    File::open(&file).map_err(|e| format!("open {}: {e}", file.display()))?;
    for path in ["/etc/passwd", "/proc/self/status"] {
        File::open(path).map(drop).map_err(|e| format!("open {path}: {e}"))?;
    }
    set_no_new_privs().map_err(|e| format!("forbid new privileges: {e}"))?;
    match File::open(&file) {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {}
        other => return Err(format!("a file that is not granted: {other:?}")),
    }
    match UdpSocket::bind("127.0.0.1:0") {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {}
        other => return Err(format!("a UDP socket: {other:?}")),
    }
    // Port 1 is never the proxy's: nothing useful listens there.
    match TcpStream::connect("127.0.0.1:1") {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {}
        other => return Err(format!("a connection that is not to the proxy: {other:?}")),
    }
    // Paths the sandbox always grants. If one of these fails, the programs are
    // refusing the setup itself, not only what lies outside the spec.
    for path in ["/etc/passwd", "/proc/self/status"] {
        File::open(path).map(drop).map_err(|e| format!("a granted file {path}: {e}"))?;
    }
    Ok(())
}
