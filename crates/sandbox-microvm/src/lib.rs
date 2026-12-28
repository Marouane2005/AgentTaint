//! Runs a program in a virtual machine of its own, tier T3.
//!
//! The machine is made for one [`SandboxSpec`] and ends with it. Inside, the
//! process sandbox enforces the same spec once more, so a program has to break
//! out of that, then take over the guest's kernel, and then the monitor, which
//! is confined itself, before it is where a program of the other tiers starts.
//!
//! The only way in and out is vsock. The host sends the granted files, takes
//! back the writable ones, and passes on input, output and connections to the
//! proxy. Who the machine works for is told to it in its one order, also when
//! it starts from a snapshot, which therefore never holds an identity.
//!
//! This needs `/dev/kvm`. Without it the answer is
//! [`SandboxError::Unenforceable`]; it never falls back to another tier.
#![cfg(target_os = "linux")]

mod files;
mod guest;
mod machine;
mod protocol;
mod relay;

pub use guest::guest_main;
pub use machine::{MachineConfig, Monitor, STAGE_ARGUMENT, Support, probe, stage_main};

use agent_os_contracts::{
    SandboxBackend, SandboxError, SandboxExit, SandboxId, SandboxSpec, SandboxStatus,
};
use files::{Granted, Part};
use machine::{Machine, Size};
use nix::unistd::{getgid, getuid};
use protocol::{
    Answer, CONTROL, Hello, Order, PROXY, STDERR, STDIN, STDOUT, Start, read_line, write_line,
};
use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The account for programs of a caller who is root.
const NOBODY: u32 = 65534;

/// How a sandboxed program ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    Exited(i32),
    /// Killed by a signal, for example for exceeding a limit.
    Killed,
    /// Ran into `wall_clock_ms`.
    TimedOut,
}

struct Sandbox {
    spec: SandboxSpec,
    status: SandboxStatus,
    prepared: Option<Prepared>,
}

/// The microVM sandbox, tier T3.
pub struct MicrovmSandbox {
    config: MachineConfig,
    helper: PathBuf,
    sandboxes: HashMap<SandboxId, Sandbox>,
    created: u64,
}

impl MicrovmSandbox {
    /// `helper` is the `agenttaint-sandbox-microvm` program, or any program
    /// that calls [`stage_main`] when its first argument is [`STAGE_ARGUMENT`].
    pub fn new(config: MachineConfig, helper: impl Into<PathBuf>) -> Self {
        Self { config, helper: helper.into(), sandboxes: HashMap::new(), created: 0 }
    }

    fn get(&mut self, id: &SandboxId) -> Result<&mut Sandbox, SandboxError> {
        self.sandboxes.get_mut(id).ok_or_else(|| SandboxError::NotFound(id.clone()))
    }

    /// Starts a machine, waits until it is ready for an order, and stores it in
    /// a new folder. It belongs to no agent: every machine that starts from it
    /// is told who it works for.
    pub fn snapshot(
        config: &MachineConfig,
        helper: &Path,
        cpus: usize,
        memory_bytes: u64,
        folder: &Path,
    ) -> Result<(), SandboxError> {
        let config = MachineConfig { snapshot: None, ..config.clone() };
        let mut machine = Machine::start(&config, helper, Size::new(cpus, memory_bytes, 0))?;
        let (idle, hello) = greet(&mut machine, config.patience())?;
        if !hello.knows_copies {
            return Err(SandboxError::Unenforceable(
                "machines started from this snapshot would all draw the same random numbers: \
                 the monitor or the guest's kernel has no VM generation ID"
                    .into(),
            ));
        }
        // Once restored by Firecracker, the guest's kernel resets every
        // connection it has, new ones as well. With this one still open, the
        // guest greets nobody before that is over. With Cloud Hypervisor there
        // is no reset, and it would wait for ever.
        let _idle = matches!(config.monitor, Monitor::Firecracker(_)).then_some(idle);
        machine.snapshot(&config, folder)
    }

    /// [`SandboxBackend::run`], telling a timeout from other ways to be killed.
    pub fn run_to_end(&mut self, id: &SandboxId) -> Result<Ending, SandboxError> {
        let sandbox = self.get(id)?;
        let Some(prepared) = sandbox.prepared.take() else {
            return Err(SandboxError::Backend(format!(
                "sandbox {id} is {:?}, not constrained; refusing to run it",
                sandbox.status
            )));
        };
        sandbox.status = SandboxStatus::Running;
        let result = prepared.run();
        self.get(id)?.status = SandboxStatus::Exited;
        result
    }
}

impl SandboxBackend for MicrovmSandbox {
    fn create(&mut self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        spec.validate().map_err(|e| SandboxError::Backend(format!("invalid sandbox spec: {e}")))?;
        self.created += 1;
        let id = format!("microvm-{}-{}", std::process::id(), self.created);
        let sandbox =
            Sandbox { spec: spec.clone(), status: SandboxStatus::Created, prepared: None };
        self.sandboxes.insert(id.clone(), sandbox);
        Ok(id)
    }

    fn constrain(&mut self, id: &SandboxId) -> Result<(), SandboxError> {
        let sandbox = self.get(id)?;
        if sandbox.status != SandboxStatus::Created {
            return Err(SandboxError::Backend(format!("sandbox {id} was already constrained")));
        }
        let spec = sandbox.spec.clone();
        let prepared = Prepared::new(&self.config, &self.helper, spec)?;
        let sandbox = self.get(id)?;
        sandbox.prepared = Some(prepared);
        sandbox.status = SandboxStatus::Constrained;
        Ok(())
    }

    fn run(&mut self, id: &SandboxId) -> Result<SandboxExit, SandboxError> {
        self.run_to_end(id).map(|ending| SandboxExit {
            code: match ending {
                Ending::Exited(code) => Some(code),
                Ending::Killed | Ending::TimedOut => None,
            },
        })
    }

    fn inspect(&self, id: &SandboxId) -> Result<SandboxStatus, SandboxError> {
        self.sandboxes.get(id).map(|s| s.status).ok_or_else(|| SandboxError::NotFound(id.clone()))
    }

    fn destroy(&mut self, id: &SandboxId) -> Result<(), SandboxError> {
        self.sandboxes.remove(id).map(drop).ok_or_else(|| SandboxError::NotFound(id.clone()))
    }
}

/// Reads until a moment, however little comes at a time.
struct Until {
    stream: UnixStream,
    deadline: Instant,
}

impl Read for Until {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buffer).map_err(|e| match e.kind() {
            io::ErrorKind::WouldBlock => io::ErrorKind::TimedOut.into(),
            _ => e,
        })
    }
}

/// Waits until the guest listens, and hears what it says first.
fn greet(machine: &mut Machine, limit: Duration) -> Result<(UnixStream, Hello), SandboxError> {
    machine.wait_for(limit, "the guest", |machine| {
        let stream = machine.connect(CONTROL).ok()?;
        // The guest says nothing more before it is asked, so nothing is lost
        // in the buffer.
        let hello = read_line(&mut BufReader::new(&stream)).ok()??;
        Some((stream, hello))
    })
}

/// The host's side of a machine's one job.
struct Session {
    granted: Granted,
    sent: BTreeSet<PathBuf>,
    nonce: String,
    control: UnixStream,
    input: BufReader<Until>,
}

fn failed(what: &str) -> impl Fn(io::Error) -> SandboxError + '_ {
    move |e| SandboxError::Backend(format!("cannot {what}: {e}"))
}

impl Session {
    /// Gives the machine its order and its files. Returns once the process
    /// sandbox inside has accepted the spec.
    fn order(
        control: UnixStream,
        spec: &SandboxSpec,
        base: &Path,
        patience: Duration,
    ) -> Result<Self, SandboxError> {
        let mut random = [0; 48];
        getrandom::fill(&mut random)
            .map_err(|e| SandboxError::Backend(format!("cannot draw random numbers: {e}")))?;
        let (nonce, entropy) = random.split_at(16);
        let (uid, gid) = match getuid().is_root() {
            true => (NOBODY, NOBODY),
            false => (getuid().as_raw(), getgid().as_raw()),
        };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let order = Order {
            nonce: hex::encode(nonce),
            spec: spec.clone(),
            uid,
            gid,
            time_ms: now.as_millis() as u64,
            entropy: hex::encode(entropy),
        };
        let granted = Granted::new(base, spec);
        let mut out = control.try_clone().map_err(failed("reach the guest"))?;
        out.set_write_timeout(Some(patience)).map_err(failed("reach the guest"))?;
        write_line(&mut out, &order).map_err(failed("give the order"))?;
        let sent = granted
            .send(Part::All, &HashMap::new(), io::BufWriter::new(out))
            .map_err(failed("send the files"))?;
        let stream = control.try_clone().map_err(failed("reach the guest"))?;
        let input = BufReader::new(Until { stream, deadline: Instant::now() + patience });
        let mut session = Self { granted, sent, nonce: order.nonce, control, input };
        match session.answer()? {
            Answer::Prepared { nonce, agent_id, session_id }
                if nonce == session.nonce
                    && agent_id == spec.agent_id
                    && session_id == spec.session_id =>
            {
                Ok(session)
            }
            Answer::Unenforceable(reason) => Err(SandboxError::Unenforceable(reason)),
            Answer::Failed(reason) => Err(SandboxError::Backend(reason)),
            _ => Err(SandboxError::Backend("the machine answers for somebody else".into())),
        }
    }

    fn answer(&mut self) -> Result<Answer, SandboxError> {
        let gone = || io::Error::from(io::ErrorKind::UnexpectedEof);
        read_line(&mut self.input)
            .and_then(|answer| answer.ok_or_else(gone))
            .map_err(failed("hear from the guest"))
    }

    fn wait_until(&mut self, limit: Duration) {
        self.input.get_mut().deadline = Instant::now() + limit;
    }

    fn start(&mut self) -> Result<(), SandboxError> {
        write_line(&mut self.control, &Start::Now).map_err(failed("start the program"))
    }

    /// The exit code of the process sandbox in the machine, once the program
    /// has ended.
    fn ended(&mut self) -> Result<Option<i32>, SandboxError> {
        match self.answer()? {
            Answer::Ended { nonce, code } if nonce == self.nonce => Ok(code),
            Answer::Failed(reason) => Err(SandboxError::Backend(reason)),
            _ => Err(SandboxError::Backend("the machine answers for somebody else".into())),
        }
    }

    /// Takes over what the program did to the writable files.
    fn take_back(&mut self, max_bytes: u64) -> Result<(), SandboxError> {
        self.granted
            .take_back(&mut self.input, &self.sent, max_bytes)
            .map_err(failed("take back the files"))
    }
}

/// A machine that has its order and waits for the start.
struct Prepared {
    session: Session,
    machine: Machine,
    wall_clock: Duration,
    patience: Duration,
}

impl Prepared {
    fn new(config: &MachineConfig, helper: &Path, spec: SandboxSpec) -> Result<Self, SandboxError> {
        machine::check_host()?;
        let cpus = spec.whole_processors()?;
        let unenforceable = |e: io::Error| SandboxError::Unenforceable(format!("grant {e}"));
        let files = Granted::new(Path::new("/"), &spec).size().map_err(unenforceable)?;
        let size = Size::new(cpus, spec.limits.memory_bytes, files);
        let patience = config.patience();
        let mut machine = Machine::start(config, helper, size)?;
        if let Some(proxy) = spec.proxy_address().map_err(SandboxError::Backend)? {
            UnixListener::bind(machine.listener(PROXY))
                .and_then(|listener| relay_to(listener, proxy))
                .map_err(failed("relay to the proxy"))?;
        }
        let (control, _) = greet(&mut machine, patience)?;
        let session = Session::order(control, &spec, Path::new("/"), patience + transfer(size))
            .map_err(|e| match e {
                SandboxError::Backend(reason) => machine.failure(&reason),
                other => other,
            })?;
        let wall_clock = Duration::from_millis(spec.limits.wall_clock_ms);
        Ok(Self { session, machine, wall_clock, patience })
    }

    fn run(mut self) -> Result<Ending, SandboxError> {
        self.session.start()?;
        let open = |port| self.machine.connect(port).map(|s| File::from(OwnedFd::from(s)));
        let [stdin, stdout, stderr] = [STDIN, STDOUT, STDERR].map(open);
        let connected = failed("connect the input and output");
        let stdin = stdin.map_err(&connected)?;
        // Ends with this process if nobody closes the input.
        thread::spawn(move || {
            if let Ok(own) = own(io::stdin()) {
                relay::pass_on(own, stdin);
            }
        });
        let output = [
            copy(stdout.map_err(&connected)?, own(io::stdout()).map_err(&connected)?),
            copy(stderr.map_err(&connected)?, own(io::stderr()).map_err(&connected)?),
        ];
        // The sandbox in the machine keeps the time. This ends a machine that no
        // longer does.
        self.session.wait_until(self.wall_clock.saturating_add(self.patience));
        let ended = self.session.ended();
        if self.session.input.get_ref().deadline <= Instant::now() {
            return Ok(Ending::TimedOut);
        }
        let code = ended.map_err(|e| self.machine.failure(&e.to_string()))?;
        for thread in output {
            let _ = thread.join();
        }
        self.session.wait_until(self.patience + transfer(self.machine.size));
        self.session.take_back(self.machine.size.bytes())?;
        // The codes with which the process sandbox says it killed the program.
        Ok(match code {
            Some(124) => Ending::TimedOut,
            Some(137) | None => Ending::Killed,
            Some(code) => Ending::Exited(code),
        })
    }
}

/// Time for files that fill a machine of this size, at a modest 64 MiB/s.
fn transfer(size: Size) -> Duration {
    Duration::from_secs(size.memory_mib / 64)
}

fn own(stream: impl std::os::fd::AsFd) -> io::Result<File> {
    Ok(stream.as_fd().try_clone_to_owned()?.into())
}

fn copy(mut from: File, mut to: File) -> JoinHandle<()> {
    thread::spawn(move || {
        let _ = io::copy(&mut from, &mut to);
        // Someone who no longer listens does not stop the program. Its output
        // has to go somewhere, or it would wait for ever.
        let _ = io::copy(&mut from, &mut io::sink());
    })
}

/// Takes connections from one machine, and no other, to its proxy.
fn relay_to(listener: UnixListener, proxy: SocketAddr) -> io::Result<()> {
    let accept = move || listener.accept().ok().map(|(s, _)| File::from(OwnedFd::from(s)));
    let connect = move || Ok(File::from(OwnedFd::from(TcpStream::connect(proxy)?)));
    relay::relay(accept, connect, |machine, proxy| relay::join(proxy, machine))
}

/// Takes back files as from a machine that had no others, for the fuzz target.
#[cfg(fuzzing)]
pub fn take_back(base: &Path, spec: &SandboxSpec, answer: &[u8]) -> io::Result<()> {
    let granted = Granted::new(base, spec);
    let sent = granted.send(Part::All, &HashMap::new(), io::sink())?;
    granted.take_back(answer, &sent, 1 << 20)
}

#[cfg(test)]
mod tests;
