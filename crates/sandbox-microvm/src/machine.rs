//! Starts a virtual machine monitor and tells it what to run.
//!
//! The machine gets a kernel, an archive with the guest program, a read-only
//! disk and a vsock device. It has no network interface. The monitor itself is
//! confined with Landlock to the files it needs, because a hole in it is the
//! way out of the machine.

use crate::guest::SANDBOX;
use agent_os_contracts::{ContractVersion, SandboxError};
use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus, path_beneath_rules,
};
use nix::sys::prctl::{set_no_new_privs, set_pdeathsig};
use nix::sys::signal::Signal;
use nix::unistd::getppid;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt::Display;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// First argument of the helper program when it starts itself.
pub const STAGE_ARGUMENT: &str = "--sandbox-stage";
const JOB_VARIABLE: &str = "AGENTTAINT_MICROVM_JOB";
const KVM: &str = "/dev/kvm";
const POLL: Duration = Duration::from_millis(2);
const MIB: u64 = 1 << 20;
/// For the kernel, the guest program and the process sandbox.
const OVERHEAD_MIB: u64 = 192;
/// Names in the folder of a machine. The monitor runs in it, so that a restored
/// machine finds its own socket under the name the snapshot has.
const API: &str = "api.sock";
const VSOCK: &str = "v.sock";
const CONSOLE: &str = "console.log";
const INITRAMFS: &str = "initramfs";
const MANIFEST: &str = "agenttaint.json";
const COMMAND_LINE: &str = "console=ttyS0 quiet reboot=k panic=1 random.trust_cpu=on";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Monitor {
    Firecracker(PathBuf),
    CloudHypervisor(PathBuf),
}

impl Monitor {
    fn program(&self) -> &Path {
        match self {
            Self::Firecracker(path) | Self::CloudHypervisor(path) => path,
        }
    }
}

/// What machines are made of. Relative paths are relative to the file this was
/// read from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineConfig {
    pub monitor: Monitor,
    /// An uncompressed Linux kernel (`vmlinux`).
    pub kernel: PathBuf,
    /// Disk image with the programs that can be run: a file system with at
    /// least `/usr`.
    pub system: PathBuf,
    /// Folder with `agenttaint-microvm-guest` and `agenttaint-sandbox`, linked
    /// statically.
    pub guest: PathBuf,
    /// Made by `snapshot`. Machines that fit start from it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<PathBuf>,
    /// How long to wait for the machine itself: to start, and to hand over
    /// files.
    #[serde(default = "patience_ms")]
    pub patience_ms: u64,
}

fn patience_ms() -> u64 {
    10_000
}

impl MachineConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        let failed = |e: &dyn Display| format!("{}: {e}", path.display());
        let text = fs::read_to_string(path).map_err(|e| failed(&e))?;
        let mut config: Self = serde_json::from_str(&text).map_err(|e| failed(&e))?;
        let base = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let base = fs::canonicalize(base).map_err(|e| failed(&e))?;
        let (Monitor::Firecracker(monitor) | Monitor::CloudHypervisor(monitor)) =
            &mut config.monitor;
        for file in [monitor, &mut config.kernel, &mut config.system, &mut config.guest] {
            *file = base.join(&*file);
        }
        config.snapshot = config.snapshot.map(|folder| base.join(folder));
        Ok(config)
    }

    pub(crate) fn patience(&self) -> Duration {
        Duration::from_millis(self.patience_ms)
    }

    /// Everything a machine is made from, to notice when one of them changed.
    fn parts(&self) -> [PathBuf; 5] {
        [
            self.monitor.program().to_owned(),
            self.kernel.clone(),
            self.system.clone(),
            self.guest.join(GUEST),
            self.guest.join(SANDBOX),
        ]
    }
}

const GUEST: &str = "agenttaint-microvm-guest";

/// Whether this host can run machines at all.
pub(crate) fn check_host() -> Result<(), SandboxError> {
    match fs::OpenOptions::new().read(true).write(true).open(KVM) {
        Ok(_) => Ok(()),
        Err(e) => Err(SandboxError::Unenforceable(format!(
            "{KVM}: {e}; microVMs need a host with hardware virtualisation and access to KVM"
        ))),
    }
}

/// What this host offers, as `probe` prints it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Support {
    pub available: bool,
    /// The version, or why it is not available.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

pub fn probe(config: &MachineConfig) -> BTreeMap<&'static str, Support> {
    let support = |result: Result<String, String>| Support {
        available: result.is_ok(),
        detail: result.unwrap_or_else(|reason| reason),
    };
    let readable = |paths: &[PathBuf]| {
        let open =
            |p: &PathBuf| File::open(p).map(drop).map_err(|e| format!("{}: {e}", p.display()));
        support(paths.iter().try_for_each(open).map(|()| String::new()))
    };
    let version = || {
        let program = config.monitor.program();
        let failed = |e: io::Error| format!("{}: {e}", program.display());
        let output = Command::new(program).arg("--version").output().map_err(failed)?;
        let text = String::from_utf8_lossy(&output.stdout);
        match output.status.success() {
            true => Ok(text.lines().next().unwrap_or_default().to_owned()),
            false => Err(format!("{}: {}", program.display(), output.status)),
        }
    };
    let [_, kernel, system, guest, sandbox] = config.parts();
    let mut found = BTreeMap::from([
        ("kvm", support(check_host().map(|()| String::new()).map_err(|e| e.to_string()))),
        ("monitor", support(version())),
        ("kernel", readable(&[kernel])),
        ("system", readable(&[system])),
        ("guest", readable(&[guest, sandbox])),
    ]);
    if let Some(folder) = &config.snapshot {
        let manifest = Manifest::load(folder, config);
        let size = manifest.map(|m| format!("{} processors, {} MiB", m.cpus, m.memory_mib));
        found.insert("snapshot", support(size));
    }
    found
}

/// Processors and memory of a machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Size {
    pub cpus: usize,
    pub memory_mib: u64,
}

impl Size {
    /// Enough for a program with these limits, and for `files` in memory.
    pub fn new(cpus: usize, memory_bytes: u64, files: u64) -> Self {
        // Firecracker wants one processor or an even number. The process
        // sandbox in the machine pins the program to the right number.
        let cpus = if cpus == 1 { 1 } else { cpus.next_multiple_of(2) };
        let memory = memory_bytes.saturating_add(files).div_ceil(MIB);
        Self { cpus, memory_mib: memory.saturating_add(OVERHEAD_MIB) }
    }

    pub fn bytes(&self) -> u64 {
        self.memory_mib.saturating_mul(MIB)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stamp {
    path: PathBuf,
    size: u64,
    /// Seconds and nanoseconds of the last change. Unlike the time of
    /// modification, nobody can set it back.
    changed: (i64, i64),
}

impl Stamp {
    fn of(path: &Path) -> io::Result<Self> {
        let meta = fs::metadata(path)?;
        Ok(Self {
            path: path.to_owned(),
            size: meta.len(),
            changed: (meta.ctime(), meta.ctime_nsec()),
        })
    }
}

/// Lies next to a snapshot and says what it is. There is no agent in it: a
/// snapshot is taken of a machine that never had an order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    contract_version: ContractVersion,
    monitor: Monitor,
    cpus: usize,
    memory_mib: u64,
    made_from: Vec<Stamp>,
    /// The files of the snapshot.
    files: Vec<Stamp>,
}

impl Manifest {
    fn load(folder: &Path, config: &MachineConfig) -> Result<Self, String> {
        let failed = |e: &dyn Display| format!("snapshot {}: {e}", folder.display());
        let text = fs::read_to_string(folder.join(MANIFEST)).map_err(|e| failed(&e))?;
        let found: Self = serde_json::from_str(&text).map_err(|e| failed(&e))?;
        let now = |stamps: &[Stamp]| -> io::Result<Vec<Stamp>> {
            stamps.iter().map(|stamp| Stamp::of(&stamp.path)).collect()
        };
        let parts = config.parts().iter().map(|p| Stamp::of(p)).collect::<io::Result<Vec<_>>>();
        let same = found.monitor == config.monitor
            && found.made_from == parts.map_err(|e| failed(&e))?
            && found.files == now(&found.files).map_err(|e| failed(&e))?;
        match same {
            true => Ok(found),
            false => Err(failed(&"it was made from other files; make a new one")),
        }
    }
}

/// A running monitor. Dropping it ends the machine and all that is in it.
pub(crate) struct Machine {
    monitor: Child,
    folder: TempDir,
    api_root: &'static str,
    pub size: Size,
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = self.monitor.kill();
        let _ = self.monitor.wait();
    }
}

fn backend(what: &str) -> impl Fn(io::Error) -> SandboxError + '_ {
    move |e| SandboxError::Backend(format!("cannot {what}: {e}"))
}

impl Machine {
    /// Starts a machine of at least this size: from the snapshot if there is
    /// one that fits, or else from the beginning.
    pub fn start(config: &MachineConfig, helper: &Path, size: Size) -> Result<Self, SandboxError> {
        check_host()?;
        if let Some(folder) = &config.snapshot {
            let found = Manifest::load(folder, config).map_err(SandboxError::Unenforceable)?;
            let (cpus, memory_mib) = (found.cpus, found.memory_mib);
            if cpus >= size.cpus && memory_mib >= size.memory_mib {
                let machine =
                    Self::launch(config, helper, Size { cpus, memory_mib }, Some(folder))?;
                machine.restore(config, folder)?;
                return Ok(machine);
            }
        }
        let machine = Self::launch(config, helper, size, None)?;
        machine.boot(config)?;
        Ok(machine)
    }

    fn launch(
        config: &MachineConfig,
        helper: &Path,
        size: Size,
        snapshot: Option<&Path>,
    ) -> Result<Self, SandboxError> {
        let folder = tempfile::Builder::new()
            .prefix("agenttaint-vm-")
            .tempdir()
            .map_err(backend("create a folder"))?;
        let console = File::create(folder.path().join(CONSOLE)).map_err(backend("log"))?;
        let mut readable = config.parts().to_vec();
        readable.extend(snapshot.map(Path::to_owned));
        let (arguments, api_root) = match config.monitor {
            Monitor::Firecracker(_) => (["--api-sock", API], ""),
            Monitor::CloudHypervisor(_) => (["--api-socket", API], "/api/v1"),
        };
        let job = Job {
            launcher: std::process::id(),
            program: config.monitor.program().to_owned(),
            arguments: arguments.map(str::to_owned).to_vec(),
            folder: folder.path().to_owned(),
            readable,
        };
        let job = serde_json::to_string(&job).map_err(|e| backend("describe the job")(e.into()))?;
        let errors = console.try_clone().map_err(backend("log"))?;
        let monitor = Command::new(helper)
            .arg(STAGE_ARGUMENT)
            .env_clear()
            .env(JOB_VARIABLE, job)
            .current_dir(folder.path())
            .stdin(Stdio::null())
            .stdout(console)
            .stderr(errors)
            .spawn()
            .map_err(backend("start the helper program"))?;
        let mut machine = Self { monitor, folder, api_root, size };
        machine.wait_for(config.patience(), "the monitor", |m| {
            UnixStream::connect(m.path(API)).map(drop).ok()
        })?;
        Ok(machine)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.folder.path().join(name)
    }

    /// Where the host listens for connections from the machine to this port.
    pub fn listener(&self, port: u32) -> PathBuf {
        self.path(&format!("{VSOCK}_{port}"))
    }

    /// Tries until something works, the monitor ends or the time is up.
    pub fn wait_for<T>(
        &mut self,
        limit: Duration,
        what: &str,
        attempt: impl Fn(&Self) -> Option<T>,
    ) -> Result<T, SandboxError> {
        let started = Instant::now();
        loop {
            if let Some(done) = attempt(self) {
                return Ok(done);
            }
            let ended = self.monitor.try_wait().map_err(backend("watch the monitor"))?;
            if ended.is_some() || started.elapsed() > limit {
                let why = if ended.is_some() { "the monitor ended" } else { "it took too long" };
                return Err(self.failure(&format!("{what} did not start: {why}")));
            }
            std::thread::sleep(POLL);
        }
    }

    /// An error with the last lines of the console.
    pub fn failure(&self, what: &str) -> SandboxError {
        let console = fs::read(self.path(CONSOLE)).unwrap_or_default();
        let console = String::from_utf8_lossy(&console).into_owned();
        let lines: Vec<&str> = console.lines().filter(|line| !line.trim().is_empty()).collect();
        let last = lines.get(lines.len().saturating_sub(8)..).unwrap_or_default().join(" | ");
        SandboxError::Backend(match last.is_empty() {
            true => what.to_owned(),
            false => format!("{what} (console: {last})"),
        })
    }

    /// Connects to a port of the guest. Fails while nobody listens there.
    pub fn connect(&self, port: u32) -> io::Result<UnixStream> {
        let mut stream = UnixStream::connect(self.path(VSOCK))?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        // In one piece: Firecracker hangs up if it reads only a part.
        stream.write_all(format!("CONNECT {port}\n").as_bytes())?;
        // Byte by byte: what follows the line belongs to the connection.
        let mut line = Vec::new();
        while line.last() != Some(&b'\n') && line.len() < 32 {
            let mut byte = [0];
            stream.read_exact(&mut byte)?;
            line.extend(byte);
        }
        match line.starts_with(b"OK ") {
            true => Ok(stream),
            false => Err(ErrorKind::ConnectionRefused.into()),
        }
    }

    fn api(&self, method: &str, path: &str, body: &Value) -> Result<(), SandboxError> {
        let mut stream =
            UnixStream::connect(self.path(API)).map_err(backend("reach the monitor"))?;
        let target = format!("{}{path}", self.api_root);
        match ask(&mut stream, method, &target, body) {
            Ok((200..=299, _)) => Ok(()),
            Ok((status, text)) => {
                Err(self
                    .failure(&format!("the monitor refused {target}: {status} {}", text.trim())))
            }
            Err(e) => Err(self.failure(&format!("the monitor did not answer {target}: {e}"))),
        }
    }

    fn calls(&self, calls: &[Call]) -> Result<(), SandboxError> {
        calls.iter().try_for_each(|(method, path, body)| self.api(method, path, body))
    }

    /// Puts the programs of the guest where the monitor finds them.
    fn unpack(&self, config: &MachineConfig) -> Result<(), SandboxError> {
        let archive = File::create(self.path(INITRAMFS)).and_then(|out| {
            let programs = [("init", GUEST), (SANDBOX, SANDBOX)];
            write_archive(out, &programs.map(|(name, file)| (name, config.guest.join(file))))
        });
        archive.map_err(backend("build the initial file system"))
    }

    fn boot(&self, config: &MachineConfig) -> Result<(), SandboxError> {
        self.unpack(config)?;
        self.calls(&boot_calls(config, self.size))
    }

    fn restore(&self, config: &MachineConfig, folder: &Path) -> Result<(), SandboxError> {
        // Cloud Hypervisor opens every file again that it once booted from.
        self.unpack(config)?;
        self.calls(&restore_calls(&config.monitor, folder))
    }

    /// Writes the state of this machine to a new folder.
    pub fn snapshot(&self, config: &MachineConfig, folder: &Path) -> Result<(), SandboxError> {
        let write = backend("write the snapshot");
        // Not under its name until it is complete.
        let state = self.path("snapshot");
        fs::DirBuilder::new().mode(0o700).create(&state).map_err(&write)?;
        self.calls(&snapshot_calls(&config.monitor, &state))?;
        fs::DirBuilder::new().mode(0o700).create(folder).map_err(&write)?;
        let mut files = Vec::new();
        for file in fs::read_dir(&state).map_err(&write)? {
            let file = file.map_err(&write)?;
            let target = folder.join(file.file_name());
            if fs::rename(file.path(), &target).is_err() {
                // On another file system.
                fs::copy(file.path(), &target).map_err(&write)?;
            }
            files.push(Stamp::of(&target).map_err(&write)?);
        }
        let parts = config.parts();
        let made_from = parts.iter().map(|p| Stamp::of(p)).collect::<io::Result<_>>();
        let manifest = Manifest {
            contract_version: ContractVersion::CURRENT,
            monitor: config.monitor.clone(),
            cpus: self.size.cpus,
            memory_mib: self.size.memory_mib,
            made_from: made_from.map_err(&write)?,
            files,
        };
        let text = serde_json::to_vec_pretty(&manifest).map_err(|e| write(e.into()))?;
        fs::write(folder.join(MANIFEST), text).map_err(&write)
    }
}

type Call = (&'static str, &'static str, Value);

/// What each monitor is asked, in order. All names are relative to the folder
/// of the machine, or absolute.
fn boot_calls(config: &MachineConfig, size: Size) -> Vec<Call> {
    match &config.monitor {
        Monitor::Firecracker(_) => vec![
            (
                "PUT",
                "/boot-source",
                json!({"kernel_image_path": config.kernel, "initrd_path": INITRAMFS,
                       "boot_args": COMMAND_LINE}),
            ),
            (
                "PUT",
                "/drives/system",
                json!({"drive_id": "system", "path_on_host": config.system,
                       "is_root_device": false, "is_read_only": true}),
            ),
            (
                "PUT",
                "/machine-config",
                json!({"vcpu_count": size.cpus, "mem_size_mib": size.memory_mib}),
            ),
            ("PUT", "/vsock", json!({"guest_cid": 3, "uds_path": VSOCK})),
            ("PUT", "/entropy", json!({})),
            ("PUT", "/actions", json!({"action_type": "InstanceStart"})),
        ],
        Monitor::CloudHypervisor(_) => vec![
            (
                "PUT",
                "/vm.create",
                json!({
                    "cpus": {"boot_vcpus": size.cpus, "max_vcpus": size.cpus},
                    "memory": {"size": size.bytes()},
                    "payload": {"kernel": config.kernel, "initramfs": INITRAMFS,
                                "cmdline": COMMAND_LINE},
                    "disks": [{"path": config.system, "readonly": true, "image_type": "Raw"}],
                    "vsock": {"cid": 3, "socket": VSOCK},
                    "serial": {"mode": "File", "file": CONSOLE},
                    "console": {"mode": "Off"},
                }),
            ),
            ("PUT", "/vm.boot", Value::Null),
        ],
    }
}

fn snapshot_calls(monitor: &Monitor, folder: &Path) -> Vec<Call> {
    match monitor {
        Monitor::Firecracker(_) => vec![
            ("PATCH", "/vm", json!({"state": "Paused"})),
            (
                "PUT",
                "/snapshot/create",
                json!({"snapshot_type": "Full", "snapshot_path": folder.join("state"),
                       "mem_file_path": folder.join("memory")}),
            ),
        ],
        Monitor::CloudHypervisor(_) => vec![
            ("PUT", "/vm.pause", Value::Null),
            (
                "PUT",
                "/vm.snapshot",
                json!({"destination_url": format!("file://{}", folder.display())}),
            ),
        ],
    }
}

fn restore_calls(monitor: &Monitor, folder: &Path) -> Vec<Call> {
    match monitor {
        Monitor::Firecracker(_) => vec![(
            "PUT",
            "/snapshot/load",
            json!({"snapshot_path": folder.join("state"), "resume_vm": true,
                   "mem_backend": {"backend_type": "File",
                                   "backend_path": folder.join("memory")}}),
        )],
        Monitor::CloudHypervisor(_) => vec![(
            "PUT",
            "/vm.restore",
            json!({"source_url": format!("file://{}", folder.display()), "resume": true}),
        )],
    }
}

/// One HTTP request to a monitor. Returns the status and the body.
fn ask(
    stream: &mut UnixStream,
    method: &str,
    target: &str,
    body: &Value,
) -> io::Result<(u16, String)> {
    let bad = |what: &str| io::Error::new(ErrorKind::InvalidData, what.to_owned());
    let body = if body.is_null() { String::new() } else { body.to_string() };
    write!(
        stream,
        "{method} {target} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )?;
    // Loading a snapshot, or writing one, takes a while.
    stream.set_read_timeout(Some(Duration::from_secs(120)))?;
    let mut reader = BufReader::new(stream.take(MIB));
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let status = line.split(' ').nth(1).and_then(|code| code.parse().ok());
    let status = status.ok_or_else(|| bad("not an HTTP response"))?;
    let mut length = 0;
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        if line.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().map_err(|_| bad("content length"))?;
            }
        }
    }
    let mut text = Vec::new();
    reader.take(length).read_to_end(&mut text)?;
    Ok((status, String::from_utf8_lossy(&text).into_owned()))
}

/// Writes the archive that the kernel unpacks as its first file system: `cpio`
/// in the format `newc`, with programs in the top folder.
fn write_archive(mut out: impl Write, programs: &[(&str, PathBuf)]) -> io::Result<()> {
    let mut add = |name: &str, mode: u32, contents: &[u8]| -> io::Result<()> {
        let size = u32::try_from(contents.len())
            .map_err(|_| io::Error::new(ErrorKind::InvalidData, "a program is too large"))?;
        // Inode, mode, user, group, links, time, size, device and special
        // device in two parts each, length of the name with its end, checksum.
        let fields = [0, mode, 0, 0, 1, 0, size, 0, 0, 0, 0, name.len() as u32 + 1, 0];
        let mut head = String::from("070701");
        for field in fields {
            head += &format!("{field:08X}");
        }
        head += name;
        let padding = |length: usize| length.next_multiple_of(4) - length;
        out.write_all(head.as_bytes())?;
        out.write_all(&vec![0; 1 + padding(head.len() + 1)])?;
        out.write_all(contents)?;
        out.write_all(&vec![0; padding(contents.len())])
    };
    for (name, path) in programs {
        let contents = fs::read(path)
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
        add(name, 0o100_755, &contents)?;
    }
    add("TRAILER!!!", 0, &[])?;
    out.flush()
}

/// How the helper program starts the monitor.
#[derive(Serialize, Deserialize)]
struct Job {
    launcher: u32,
    program: PathBuf,
    arguments: Vec<String>,
    folder: PathBuf,
    readable: Vec<PathBuf>,
}

/// Entry point of the helper program when its first argument is
/// [`STAGE_ARGUMENT`]: gives up what the monitor does not need and becomes it.
pub fn stage_main() -> ExitCode {
    let become_monitor = || -> Result<(), String> {
        let text = std::env::var(JOB_VARIABLE).map_err(|_| "not meant to be started by hand")?;
        let job: Job = serde_json::from_str(&text).map_err(|e| format!("read the job: {e}"))?;
        // The machine must not outlive the one who knows whose it is.
        set_pdeathsig(Signal::SIGKILL).map_err(|e| format!("follow the launcher: {e}"))?;
        if u32::try_from(getppid().as_raw()) != Ok(job.launcher) {
            return Err("follow the launcher: it is gone".into());
        }
        confine(&job).map_err(|e| format!("confine the monitor: {e}"))?;
        let mut monitor = Command::new(&job.program);
        let error = monitor.args(&job.arguments).env_clear().exec();
        Err(format!("start {}: {error}", job.program.display()))
    };
    if let Err(reason) = become_monitor() {
        eprintln!("agenttaint-sandbox-microvm: {reason}");
    }
    ExitCode::from(125)
}

fn confine(job: &Job) -> Result<(), String> {
    set_no_new_privs().map_err(|e| e.to_string())?;
    let latest = ABI::V6;
    let apply = || -> Result<_, landlock::RulesetError> {
        let read = AccessFs::from_read(latest);
        let own = [job.folder.as_path(), Path::new(KVM), Path::new("/dev/null")];
        Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(ABI::V1))?
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(AccessFs::from_all(latest))?
            .handle_access(AccessNet::from_all(latest))?
            .create()?
            // Libraries, if the monitor is not static, and what it reads about
            // the processors.
            .add_rules(path_beneath_rules(
                ["/lib", "/lib64", "/usr/lib", "/proc", "/sys", "/dev/urandom", "/dev/random"],
                read,
            ))?
            .add_rules(path_beneath_rules(&job.readable, read))?
            .add_rules(path_beneath_rules(own, AccessFs::from_all(latest)))?
            .restrict_self()
    };
    match apply() {
        Ok(status) if status.ruleset != RulesetStatus::NotEnforced => Ok(()),
        Ok(_) => Err("this kernel has no Landlock".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn config(folder: &Path, monitor: fn(PathBuf) -> Monitor) -> MachineConfig {
        fs::create_dir(folder.join("guest")).unwrap();
        for name in ["monitor", "kernel", "system", "guest/agenttaint-microvm-guest"] {
            fs::write(folder.join(name), name).unwrap();
        }
        fs::write(folder.join("guest/agenttaint-sandbox"), "sandbox").unwrap();
        MachineConfig {
            monitor: monitor(folder.join("monitor")),
            kernel: folder.join("kernel"),
            system: folder.join("system"),
            guest: folder.join("guest"),
            snapshot: Some(folder.join("snapshot")),
            patience_ms: 2000,
        }
    }

    #[test]
    fn paths_are_relative_to_the_machine_file() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("machine.json");
        let text = r#"{"monitor": {"firecracker": "bin/fc"}, "kernel": "/boot/vmlinux",
                       "system": "system.img", "guest": "guest", "snapshot": "warm"}"#;
        fs::write(&file, text).unwrap();
        let config = MachineConfig::load(&file).unwrap();
        let base = fs::canonicalize(folder.path()).unwrap();
        assert_eq!(config.monitor, Monitor::Firecracker(base.join("bin/fc")));
        assert_eq!(config.kernel, Path::new("/boot/vmlinux"));
        assert_eq!(
            (config.system, config.snapshot),
            (base.join("system.img"), Some(base.join("warm")))
        );
        // A network interface, for example, is not something to ask for.
        fs::write(&file, text.replace("\"guest\"", "\"network\": \"tap0\", \"guest\"")).unwrap();
        assert!(MachineConfig::load(&file).is_err());
    }

    #[test]
    fn a_machine_has_room_for_the_program_and_its_files() {
        let size = Size::new(1, 512 << 20, (100 << 20) + 1);
        assert_eq!(size, Size { cpus: 1, memory_mib: 512 + 101 + OVERHEAD_MIB });
        assert_eq!(Size::new(3, 1, 0).cpus, 4);
        // Too large for any host, and not wrapped around to something small.
        assert!(Size::new(1, u64::MAX, u64::MAX).bytes() > 1 << 60);
    }

    #[test]
    fn invariant_11_no_machine_gets_a_network_interface_or_a_disk_to_write_to() {
        let folder = tempfile::tempdir().unwrap();
        let mut config = config(folder.path(), Monitor::Firecracker);
        for monitor in [Monitor::Firecracker as fn(PathBuf) -> Monitor, Monitor::CloudHypervisor] {
            config.monitor = monitor("monitor".into());
            let calls = boot_calls(&config, Size { cpus: 2, memory_mib: 300 });
            let text = serde_json::to_string(&calls).unwrap();
            assert!(!text.contains("net") && !text.contains("tap"), "{text}");
            assert_eq!(text.matches("path_on_host").count() + text.matches("\"disks\"").count(), 1);
            assert!(text.contains("\"is_read_only\":true") || text.contains("\"readonly\":true"));
        }
    }

    /// A monitor that notes what it is asked and answers from a list.
    fn monitor(answers: &[&'static str]) -> (Machine, thread::JoinHandle<Vec<String>>) {
        let folder = tempfile::tempdir().unwrap();
        let listener = std::os::unix::net::UnixListener::bind(folder.path().join(API)).unwrap();
        let answers = answers.to_vec();
        let asked = thread::spawn(move || {
            let answer = |answer: &str| {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let (mut first, mut length) = (String::new(), 0);
                reader.read_line(&mut first).unwrap();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if let Some(value) = line.strip_prefix("Content-Length: ") {
                        length = value.trim().parse().unwrap();
                    }
                    if line == "\r\n" {
                        break;
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                stream.write_all(answer.as_bytes()).unwrap();
                first.trim_end_matches(" HTTP/1.1\r\n").to_owned()
            };
            answers.into_iter().map(answer).collect()
        });
        let monitor = Command::new("sleep").arg("60").spawn().unwrap();
        let size = Size { cpus: 1, memory_mib: 256 };
        (Machine { monitor, folder, api_root: "/api/v1", size }, asked)
    }

    const DONE: &str = "HTTP/1.1 204 No Content\r\n\r\n";

    #[test]
    fn the_monitor_is_asked_in_order_and_its_refusal_ends_it() {
        let folder = tempfile::tempdir().unwrap();
        let config = config(folder.path(), Monitor::CloudHypervisor);
        let (machine, asked) = monitor(&[DONE, DONE]);
        machine.boot(&config).unwrap();
        assert_eq!(asked.join().unwrap(), ["PUT /api/v1/vm.create", "PUT /api/v1/vm.boot"]);

        let refusal = "HTTP/1.1 400 Bad Request\r\ncontent-length: 7\r\n\r\nno room";
        let (machine, asked) = monitor(&[refusal]);
        fs::write(machine.path(CONSOLE), "first\n\nlast words\n").unwrap();
        let error = machine.boot(&config).unwrap_err().to_string();
        assert!(error.contains("400 no room") && error.contains("first | last words"), "{error}");
        assert_eq!(asked.join().unwrap().len(), 1, "went on after a refusal");

        for broken in [
            "",
            "HTTP/1.1",
            "HTTP/1.1 204 No Content\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
        ] {
            let (machine, asked) = monitor(&[broken]);
            assert!(machine.boot(&config).is_err(), "{broken:?}");
            asked.join().unwrap();
        }
    }

    #[test]
    fn a_snapshot_is_only_used_with_what_it_was_made_from() {
        let folder = tempfile::tempdir().unwrap();
        let mut config = config(folder.path(), Monitor::Firecracker);
        let snapshot = folder.path().join("snapshot");
        let (machine, asked) = monitor(&[DONE, DONE]);
        machine.snapshot(&config, &snapshot).unwrap();
        assert_eq!(asked.join().unwrap(), ["PATCH /api/v1/vm", "PUT /api/v1/snapshot/create"]);
        assert_eq!(fs::metadata(&snapshot).unwrap().mode() & 0o777, 0o700);
        // Nobody's name is in there.
        let text = fs::read_to_string(snapshot.join(MANIFEST)).unwrap();
        assert!(!text.contains("agent_id") && !text.contains("session"), "{text}");
        let found = Manifest::load(&snapshot, &config).unwrap();
        assert_eq!((found.cpus, found.memory_mib), (1, 256));
        // Never over an existing one.
        let (machine, _asked) = monitor(&[DONE, DONE]);
        assert!(machine.snapshot(&config, &snapshot).is_err());

        let monitor = config.monitor.clone();
        config.monitor = Monitor::CloudHypervisor(monitor.program().to_owned());
        assert!(Manifest::load(&snapshot, &config).is_err());
        config.monitor = monitor;
        Manifest::load(&snapshot, &config).unwrap();
        fs::write(folder.path().join("guest/agenttaint-sandbox"), "a newer one").unwrap();
        let error = Manifest::load(&snapshot, &config).unwrap_err();
        assert!(error.contains("make a new one"), "{error}");
    }

    #[test]
    fn the_archive_holds_the_programs() {
        let folder = tempfile::tempdir().unwrap();
        let path = |name: &str| folder.path().join(name);
        fs::write(path("one"), "contents").unwrap();
        fs::write(path("two"), "of another length").unwrap();
        let mut archive = Vec::new();
        write_archive(&mut archive, &[("init", path("one")), ("other", path("two"))]).unwrap();
        let mut rest = archive.as_slice();
        let mut found = Vec::new();
        while !rest.is_empty() {
            let field = |n: usize| {
                let digits = std::str::from_utf8(&rest[6 + 8 * n..14 + 8 * n]).unwrap();
                usize::from_str_radix(digits, 16).unwrap()
            };
            assert_eq!(&rest[..6], b"070701");
            let (mode, size, name) = (field(1), field(6), field(11));
            let start = (110 + name).next_multiple_of(4);
            let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
            found.push((text(&rest[110..109 + name]), mode, text(&rest[start..start + size])));
            rest = &rest[(start + size).next_multiple_of(4)..];
        }
        assert_eq!(
            found,
            [
                ("init".into(), 0o100_755, "contents".into()),
                ("other".into(), 0o100_755, "of another length".into()),
                ("TRAILER!!!".into(), 0, String::new()),
            ]
        );
        assert!(write_archive(&mut archive, &[("init", path("missing"))]).is_err());
    }
}
