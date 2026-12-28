//! The program that is process 1 of the machine. It holds no rules of its own:
//! it unpacks what it is given, has the process sandbox enforce the spec, and
//! sends back what changed.

use crate::files::{Granted, Part};
use crate::protocol::{
    Answer, CONTROL, Hello, Order, PROXY, STDERR, STDIN, STDOUT, Start, read_line, write_line,
};
use crate::relay::{join, pass_on, relay};
use agent_os_contracts::{ContractVersion, NetworkPolicy};
use nix::mount::{MsFlags, mount};
use nix::sys::socket::{
    AddressFamily, Backlog, SockFlag, SockType, VsockAddr, accept4, bind, connect, listen, socket,
};
use nix::sys::time::TimeSpec;
use nix::time::{ClockId, clock_settime};
use nix::unistd::{chdir, chroot, geteuid};
use std::collections::HashMap;
use std::fmt::Display;
use std::fs::{self, File};
use std::io::{self, BufReader, ErrorKind};
use std::net::{Ipv4Addr, TcpListener};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// The process sandbox, in the archive the kernel unpacks.
pub(crate) const SANDBOX: &str = "agenttaint-sandbox";
/// Where it runs from. Not visible in the sandbox.
const OWN: &str = "run/agenttaint";
const SYSTEM_DISK: &str = "/dev/vda";
/// The host has a `vsock` address too.
const HOST: u32 = 2;

type Step<T> = Result<T, String>;

fn step<T>(what: &str, result: Result<T, impl Display>) -> Step<T> {
    result.map_err(|e| format!("{what}: {e}"))
}

/// How the guest reaches the host.
pub(crate) trait Outside {
    fn accept(&self, port: u32) -> io::Result<File>;
    fn connect(&self, port: u32) -> io::Result<File>;
    /// Takes on the time and random numbers of an order.
    fn wake(&self, order: &Order) -> Step<()>;
}

pub(crate) struct Guest {
    /// `/` in a machine.
    pub base: PathBuf,
    pub sandbox: PathBuf,
    pub knows_copies: bool,
}

impl Guest {
    /// Waits for the one order, and carries it out.
    pub fn serve(&self, outside: &Arc<impl Outside + Send + Sync + 'static>) -> Step<()> {
        let hello =
            Hello { contract_version: ContractVersion::CURRENT, knows_copies: self.knows_copies };
        let (order, mut input, mut control) = loop {
            let mut control = step("accept the host", outside.accept(CONTROL))?;
            let mut input = BufReader::new(step("accept the host", control.try_clone())?);
            // The host may only be looking whether anybody is there yet.
            if write_line(&mut control, &hello).is_err() {
                continue;
            }
            match read_line::<Order>(&mut input) {
                Ok(Some(order)) => break (order, input, control),
                Ok(None) => {}
                Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
                Err(e) => return Err(format!("read the order: {e}")),
            }
        };
        let result = self.carry_out(outside, &order, &mut input, &mut control);
        if let Err(reason) = &result {
            let _ = write_line(&mut control, &Answer::Failed(reason.clone()));
        }
        result
    }

    fn carry_out(
        &self,
        outside: &Arc<impl Outside + Send + Sync + 'static>,
        order: &Order,
        input: &mut BufReader<File>,
        control: &mut File,
    ) -> Step<()> {
        outside.wake(order)?;
        let granted = Granted::new(&self.base, &order.spec);
        let owner = geteuid().is_root().then_some((order.uid, order.gid));
        step("unpack the files", granted.unpack(&mut *input, owner))?;
        let mut spec = order.spec.clone();
        if let Some(address) = spec.proxy_address()? {
            // In here, the proxy is always on the loopback interface.
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, address.port()));
            let listener = step("listen in place of the proxy", listener)?;
            let outside = Arc::clone(outside);
            let accept = move || listener.accept().ok().map(|(c, _)| File::from(OwnedFd::from(c)));
            step("relay to the proxy", relay(accept, move || outside.connect(PROXY), join))?;
            let address = format!("127.0.0.1:{}", address.port());
            spec.network = NetworkPolicy::ProxyOnly { address };
        }
        let own = self.base.join(OWN);
        step("write the spec", fs::create_dir_all(&own))?;
        let spec_file = own.join("spec.json");
        step("write the spec", fs::write(&spec_file, step("spec", serde_json::to_vec(&spec))?))?;
        let sandbox = |verb: &str| {
            let mut command = Command::new(&self.sandbox);
            command.arg(verb).arg("--spec").arg(&spec_file).env_clear();
            if let Some((uid, gid)) = owner {
                command.uid(uid).gid(gid);
            }
            command
        };
        let check = step("start the sandbox", sandbox("check").stdin(Stdio::null()).output())?;
        if !check.status.success() {
            let said = String::from_utf8_lossy(&check.stderr);
            let reason = said.trim().trim_start_matches("agenttaint-sandbox: ");
            let answer = Answer::Unenforceable(format!("in the machine: {reason}"));
            return step("answer", write_line(control, &answer));
        }
        let before = step("look at the files", granted.stamps(Part::Writable))?;
        let answer = Answer::Prepared {
            nonce: order.nonce.clone(),
            agent_id: spec.agent_id.clone(),
            session_id: spec.session_id.clone(),
        };
        step("answer", write_line(control, &answer))?;
        if step("wait for the start", read_line::<Start>(input))?.is_none() {
            return Ok(());
        }
        let code = self.run(outside.as_ref(), sandbox("run"))?;
        step("answer", write_line(control, &Answer::Ended { nonce: order.nonce.clone(), code }))?;
        step("send the files", granted.send(Part::Writable, &before, control)).map(drop)
    }

    /// Runs the sandbox with the host's input and output, and returns once all
    /// of its output is on the way.
    fn run(&self, outside: &impl Outside, mut command: Command) -> Step<Option<i32>> {
        let [stdin, stdout, stderr] = [STDIN, STDOUT, STDERR].map(|port| outside.accept(port));
        let (stdin, stdout, stderr) =
            (step("input", stdin)?, step("output", stdout)?, step("errors", stderr)?);
        // A program cannot open a socket by name, as in `/dev/stdout`.
        command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = step("start the sandbox", command.spawn())?;
        if let Some(to) = child.stdin.take() {
            thread::spawn(move || pass_on(stdin, File::from(OwnedFd::from(to))));
        }
        let out = child
            .stdout
            .take()
            .map(|from| thread::spawn(move || pass_on(File::from(OwnedFd::from(from)), stdout)));
        let err = child
            .stderr
            .take()
            .map(|from| thread::spawn(move || pass_on(File::from(OwnedFd::from(from)), stderr)));
        let status = step("wait for the sandbox", child.wait())?;
        for thread in [out, err].into_iter().flatten() {
            let _ = thread.join();
        }
        Ok(status.code())
    }
}

/// The host as seen from a machine.
struct Vsock {
    listeners: HashMap<u32, OwnedFd>,
}

impl Vsock {
    fn listen() -> nix::Result<Self> {
        let open = |port| {
            let listener = vsock()?;
            bind(listener.as_raw_fd(), &VsockAddr::new(u32::MAX, port))?;
            listen(&listener, Backlog::new(4)?)?;
            Ok((port, listener))
        };
        let listeners = [CONTROL, STDIN, STDOUT, STDERR].into_iter().map(open);
        Ok(Self { listeners: listeners.collect::<nix::Result<_>>()? })
    }
}

fn vsock() -> nix::Result<OwnedFd> {
    socket(AddressFamily::Vsock, SockType::Stream, SockFlag::SOCK_CLOEXEC, None)
}

impl Outside for Vsock {
    fn accept(&self, port: u32) -> io::Result<File> {
        let listener = self.listeners.get(&port).ok_or(ErrorKind::NotFound)?;
        Ok(accept4(listener, SockFlag::SOCK_CLOEXEC)?.into())
    }

    fn connect(&self, port: u32) -> io::Result<File> {
        let stream = vsock()?;
        connect(stream.as_raw_fd(), &VsockAddr::new(HOST, port))?;
        Ok(stream.into())
    }

    fn wake(&self, order: &Order) -> Step<()> {
        let now = TimeSpec::from_duration(Duration::from_millis(order.time_ms));
        step("set the clock", clock_settime(ClockId::CLOCK_REALTIME, now))?;
        step("mix in random numbers", fs::write("/dev/urandom", &order.entropy))
    }
}

/// Main program of the guest.
pub fn guest_main() -> ExitCode {
    if std::process::id() != 1 {
        eprintln!("agenttaint-microvm-guest: only runs as process 1 of a microVM");
        return ExitCode::FAILURE;
    }
    let run = || {
        let guest = start()?;
        let outside = Arc::new(step("listen for the host", Vsock::listen())?);
        guest.serve(&outside)
    };
    if let Err(reason) = run() {
        // Goes to the console, which the host shows if it gets no answer.
        eprintln!("agenttaint-microvm-guest: {reason}");
        return ExitCode::FAILURE;
    }
    // The host has everything and ends the machine. Were this to return first,
    // the kernel would panic, and with it what is still in the sockets is lost.
    loop {
        thread::park();
    }
}

/// Turns what the kernel starts with into an ordinary system: the read-only
/// disk with a layer in memory above it.
fn start() -> Step<Guest> {
    let none = None::<&str>;
    let mount_new = |kind: &str, target: &str, flags, options: Option<&str>| -> Step<()> {
        step(&format!("create {target}"), fs::create_dir_all(target))?;
        step(&format!("mount {target}"), mount(Some(kind), target, Some(kind), flags, options))
    };
    let kernel = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    mount_new("proc", "/proc", kernel, none)?;
    mount_new("devtmpfs", "/dev", MsFlags::MS_NOSUID, none)?;
    step("create /disk", fs::create_dir_all("/disk"))?;
    let kinds = step("list file systems", fs::read_to_string("/proc/filesystems"))?;
    let read_only = MsFlags::MS_RDONLY | MsFlags::MS_NODEV | MsFlags::MS_NOSUID;
    let mounted = kinds
        .lines()
        .filter(|line| !line.starts_with("nodev"))
        .any(|kind| mount(Some(SYSTEM_DISK), "/disk", Some(kind.trim()), read_only, none).is_ok());
    if !mounted {
        return Err(format!("mount the system image: this kernel cannot read {SYSTEM_DISK}"));
    }
    // Without a size, half of the memory; what is granted can be more.
    let flags = MsFlags::MS_NODEV | MsFlags::MS_NOSUID;
    mount_new("tmpfs", "/memory", flags, Some("mode=0755,size=100%"))?;
    for folder in ["/memory/above", "/memory/work", "/new"] {
        step("create a folder", fs::create_dir(folder))?;
    }
    step("open the root", fs::set_permissions("/memory/above", PermissionsExt::from_mode(0o755)))?;
    let layers = "lowerdir=/disk,upperdir=/memory/above,workdir=/memory/work";
    mount_new("overlay", "/new", flags, Some(layers))?;
    for (folder, mode) in [("proc", 0o555), ("sys", 0o555), ("dev", 0o755), ("tmp", 0o1777)] {
        let folder = Path::new("/new").join(folder);
        step("create a folder", fs::create_dir_all(&folder))?;
        step("open a folder", fs::set_permissions(&folder, PermissionsExt::from_mode(mode)))?;
    }
    let own = Path::new("/new").join(OWN);
    step("create a folder", fs::create_dir_all(&own))?;
    let sandbox = own.join(SANDBOX);
    step("install the sandbox", fs::copy(Path::new("/").join(SANDBOX), &sandbox))?;
    step("install the sandbox", fs::set_permissions(sandbox, PermissionsExt::from_mode(0o755)))?;
    for folder in ["/proc", "/dev"] {
        let target = format!("/new{folder}");
        step("move a mount", mount(Some(folder), &*target, none, MsFlags::MS_MOVE, none))?;
    }
    mount_new("sysfs", "/new/sys", kernel, none)?;
    // The first root cannot be left with pivot_root, only covered.
    step("enter the new root", chdir("/new"))?;
    step("switch to the new root", mount(Some("."), "/", none, MsFlags::MS_MOVE, none))?;
    step("switch to the new root", chroot("."))?;
    step("enter the new root", chdir("/"))?;
    // Up, as `ip link set lo up` does.
    step("raise the loopback interface", fs::write("/sys/class/net/lo/flags", "0x9"))?;
    // The driver holds the device if there is one. It was an ACPI driver until
    // Linux 6.10.
    let knows_copies = ["acpi", "platform"].iter().any(|bus| {
        let held = fs::read_dir(format!("/sys/bus/{bus}/drivers/vmgenid"));
        held.is_ok_and(|mut entries| {
            entries.any(|entry| entry.is_ok_and(|e| e.path().join("driver").exists()))
        })
    });
    Ok(Guest { base: "/".into(), sandbox: Path::new("/").join(OWN).join(SANDBOX), knows_copies })
}
