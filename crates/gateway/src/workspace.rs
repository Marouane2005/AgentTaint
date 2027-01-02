//! Runs commands and opens files for the agent, in one folder.
//!
//! The agent asks over a Unix socket, one JSON object per connection, and never
//! gets the folder itself: each request is decided like any other action, then
//! carried out here. Commands run in a sandbox. What a command prints
//! or a file holds is registered before the agent sees it.

use crate::files::{Accesses, Decider, Files, Origin};
use crate::mcp::summary;
use crate::{Chain, Config, Gateway, McpFirewall, Outcome, Permit, WorkspaceConfig, explain};
use agent_os_contracts::{
    ActionRequest, ArgumentKind, ContractVersion, FileAccess, NetworkPolicy, OperationKind,
    PolicyDecision, RiskTier, SourceKind, Trust, TypedArgument, sha256_of_file,
};
pub use agent_os_kernel_bus::{ask, bind};
pub(crate) use agent_os_policy_engine::WORKSPACE;
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Instant;

/// Everything the agent reads stays in memory, so single answers are bounded.
const MAX_CONTENT: u64 = 1 << 20;
const MAX_CONNECTIONS: usize = 16;
/// Refusals logged per command.
pub(crate) const MAX_DENIALS: usize = 100;
/// Refusals explained to the agent per command.
const MAX_REASONS: usize = 5;
/// Exit code of `agenttaint-sandbox` when it did not run the program.
const NOT_RUN: i32 = 125;

/// What the agent asks for. Paths are relative to the workspace or inside it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Shell {
        command: String,
        #[serde(default)]
        working_dir: PathBuf,
    },
    Read {
        path: PathBuf,
    },
    Write {
        path: PathBuf,
        content: String,
    },
}

impl Request {
    /// The action to decide, with the path that will be used.
    fn action(&self, root: &Path) -> Result<(OperationKind, Vec<Argument>, RiskTier), String> {
        let path = |name, path| Ok::<_, String>((name, ArgumentKind::Path, within(root, path)?));
        Ok(match self {
            Self::Shell { command, working_dir } => (
                OperationKind::ShellExec,
                vec![
                    ("command", ArgumentKind::Command, command.clone()),
                    path("working_dir", working_dir)?,
                ],
                RiskTier::High,
            ),
            Self::Read { path: file } => {
                (OperationKind::FileOpen, vec![path("path", file)?], RiskTier::Low)
            }
            Self::Write { path: file, content } => (
                OperationKind::FileWrite,
                vec![path("path", file)?, ("content", ArgumentKind::Content, content.clone())],
                RiskTier::Medium,
            ),
        })
    }
}

type Argument = (&'static str, ArgumentKind, String);

/// The absolute path of something in the workspace. Climbing out by name is
/// refused here, climbing out by symbolic link when the file is opened.
fn within(root: &Path, path: &Path) -> Result<String, String> {
    // Without a final slash or `.`, so that it is spelled as in a capability.
    let full: PathBuf = root.join(path).components().collect();
    let plain = |c| matches!(c, Component::RootDir | Component::Normal(_));
    if !full.starts_with(root) || !full.components().all(plain) {
        return Err(format!("{} is not in the workspace {}", path.display(), root.display()));
    }
    full.into_os_string().into_string().map_err(|_| "the path is not Unicode".to_owned())
}

impl Gateway {
    /// Decides on a command or on access to a file of the workspace `root`. The
    /// error says what is wrong with a request that names nothing in it.
    pub fn authorize_workspace(
        &mut self,
        agent_id: &str,
        session_id: &str,
        root: &Path,
        request: &Request,
    ) -> Result<Outcome, String> {
        let (request, risk) = action(agent_id, session_id, root, request)?;
        Ok(self.authorize(request, risk, None))
    }
}

fn action(
    agent_id: &str,
    session_id: &str,
    root: &Path,
    request: &Request,
) -> Result<(ActionRequest, RiskTier), String> {
    let (operation, arguments, risk) = request.action(root)?;
    let arguments: BTreeMap<_, _> = arguments
        .into_iter()
        .map(|(name, kind, value)| (name.to_owned(), TypedArgument { kind, value: json!(value) }))
        .collect();
    let request = ActionRequest {
        contract_version: ContractVersion::CURRENT,
        agent_id: agent_id.to_owned(),
        session_id: session_id.to_owned(),
        operation,
        target: WORKSPACE.to_owned(),
        arguments,
        declared_lineage: BTreeMap::new(),
        observed_inputs: Vec::new(),
    };
    Ok((request, risk))
}

pub struct Workspace {
    firewall: Arc<Mutex<McpFirewall>>,
    config: WorkspaceConfig,
    root: OwnedFd,
    sandbox: PathBuf,
    files: Files,
    /// The operator's risk for the targets of [`Decider`].
    risks: BTreeMap<String, RiskTier>,
}

impl Workspace {
    /// `sandbox` is the program that [`Config::sandbox`] names.
    pub fn new(
        config: &Config,
        firewall: Arc<Mutex<McpFirewall>>,
        sandbox: PathBuf,
    ) -> io::Result<Self> {
        let missing = || io::Error::new(ErrorKind::NotFound, "the configuration has no workspace");
        let risks = config.tools.iter().map(|(name, tool)| (name.clone(), tool.risk)).collect();
        let config = config.workspace.clone().ok_or_else(missing)?;
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let root = openat2(CWD, &config.root, flags, Mode::empty(), ResolveFlags::NO_SYMLINKS)?;
        Ok(Self { firewall, config, root, sandbox, files: Files::default(), risks })
    }

    pub fn serve(self, listener: &UnixListener) -> io::Result<()> {
        agent_os_kernel_bus::serve(listener, MAX_CONNECTIONS, move |_, request| {
            let request = serde_json::from_value(request);
            self.handle(None, &request.map_err(|e| format!("malformed request: {e}"))?)
        })
    }

    fn firewall(&self) -> Result<MutexGuard<'_, McpFirewall>, String> {
        self.firewall.lock().map_err(|_| "the firewall failed".to_owned())
    }

    /// Carries out a request if it is allowed: under `chain`, or else under the
    /// session's own capability.
    pub(crate) fn handle(&self, chain: Option<Chain>, request: &Request) -> Result<Value, String> {
        let outcome = {
            let mut firewall = self.firewall()?;
            let (agent, session) =
                (firewall.agent_id().to_owned(), firewall.session_id().to_owned());
            let (request, risk) = action(&agent, &session, &self.config.root, request)?;
            match &chain {
                Some(chain) => {
                    firewall.gateway().authorize_under(chain.clone(), request, risk, None)
                }
                None => firewall.gateway().authorize(request, risk, None),
            }
        };
        let permit = match outcome {
            Outcome::Released(permit) => permit,
            refused => return Ok(refusal(refused.decision())),
        };
        // Carried out from the permit, not from what the agent wrote.
        let argument = |name: &str| {
            let value = permit.request().arguments.get(name).and_then(|a| a.value.as_str());
            value.ok_or_else(|| format!("the permit has no {name}"))
        };
        match permit.request().operation {
            OperationKind::ShellExec => {
                self.run(&permit, chain.as_ref(), argument("command")?, argument("working_dir")?)
            }
            OperationKind::FileOpen => self.read(argument("path")?),
            OperationKind::FileWrite => {
                let (path, content) = (argument("path")?, argument("content")?);
                let origin = Origin::of_argument(permit.provenance.as_ref(), "content");
                self.files.write(path, content, origin, || self.write(path, content))
            }
            _ => Err("the permit is for something else".to_owned()),
        }
    }

    /// Tells the session of content on its way to the agent. Without an `origin`
    /// it is untrusted.
    fn observe(
        &self,
        source: SourceKind,
        name: &str,
        content: String,
        origin: Option<&Origin>,
    ) -> Result<(), String> {
        let mut firewall = self.firewall()?;
        let session = firewall.session_id().to_owned();
        let gateway = firewall.gateway();
        let kept = match origin {
            Some(origin) => gateway.observe_from(&session, source, name, content, origin, None),
            None => gateway.observe(&session, source, Trust::Untrusted, name, content),
        };
        kept.map(drop).map_err(|_| "the answer is withheld: it could not be recorded".to_owned())
    }

    fn run(
        &self,
        permit: &Permit,
        chain: Option<&Chain>,
        command: &str,
        working_dir: &str,
    ) -> Result<Value, String> {
        // The agent that was allowed to, which a capability can name.
        let ActionRequest { agent_id, session_id, .. } = permit.request();
        let mut spec = self.config.spec(agent_id, session_id, command, Path::new(working_dir));
        let failed = |e: io::Error| format!("the command was not run: {e}");
        // Not in `/tmp` itself: the kernel keeps a sandbox that runs as root from
        // opening files of others there.
        let folder = tempfile::tempdir().map_err(failed)?;
        let (file, denials) = (folder.path().join("spec.json"), folder.path().join("denials"));
        let text = serde_json::to_vec(&spec).map_err(|e| failed(e.into()))?;
        std::fs::write(&file, text).map_err(failed)?;
        let reported =
            File::create_new(&denials).and_then(|_| File::open(&denials)).map_err(failed)?;
        let mut run = Command::new(&self.sandbox);
        run.args(["run", "--spec"]).arg(&file);
        if self.config.denials {
            run.arg("--denials").arg(&denials);
        }
        let socket = folder.path().join("files.sock");
        run.args(self.config.ask_at(&socket));
        run.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let started = Instant::now();
        let mut work = || -> io::Result<_> {
            let mut child = run.spawn()?;
            let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
            let errors = thread::spawn(|| drain(stderr));
            let (stdout, stderr) = (drain(stdout), errors.join().unwrap_or_default());
            Ok((stdout, stderr, child.wait()?.code()))
        };
        let (ended, decided) = match self.config.files {
            Some(_) => {
                let (ended, accesses, origin) =
                    self.decide_files(permit, chain, &socket, work).map_err(failed)?;
                (ended, Some((accesses, origin)))
            }
            None => (work(), None),
        };
        let (stdout, stderr, code) = ended.map_err(failed)?;
        let (mut denied, mut omitted) = read_denials(reported);
        if let Some((accesses, _)) = &decided {
            denied.extend(accesses.refused.iter().cloned());
            omitted += accesses.omitted;
        }
        // The decision has the command, and values may be secrets.
        spec.command.clear();
        spec.environment.iter_mut().for_each(|(_, value)| value.clear());
        let mut ran = json!({
            "sandbox": self.sandbox.file_name().map(|name| name.to_string_lossy()),
            "spec": spec,
            "exit": code,
            "duration_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "denied": denied,
            "denied_omitted": omitted,
        });
        if let (Some((accesses, origin)), Some(ran)) = (&decided, ran.as_object_mut()) {
            ran.insert("files".to_owned(), accesses.record(origin));
        }
        self.firewall()?
            .gateway()
            .record_run(&spec.session_id, &permit.decision().decision_id, ran)
            .map_err(|_| "the answer is withheld: it could not be recorded".to_owned())?;
        let (Some(stdout), Some(stderr)) = (stdout, stderr) else {
            return Err(format!("the command wrote more than {MAX_CONTENT} bytes"));
        };
        let (accesses, origin) = decided.unzip();
        // Nobody followed what a sandbox did that never asked.
        let origin = origin.filter(|_| accesses.as_ref().is_some_and(|a| a.connected));
        self.observe(
            SourceKind::ToolResult,
            "shell",
            format!("{stdout}\n{stderr}"),
            origin.as_ref(),
        )?;
        if accesses.as_ref().is_some_and(|a| !a.connected) {
            let why = "the sandbox did not ask about files";
            return Err(format!("the command was not run: {why}. {}", stderr.trim()));
        }
        if code == Some(NOT_RUN) {
            return Err(format!("the command was not run: {}", stderr.trim()));
        }
        let reasons = accesses.map(|a| a.reasons).unwrap_or_default();
        let stderr = reasons
            .iter()
            .take(MAX_REASONS)
            .fold(stderr, |stderr, reason| format!("{stderr}\nagenttaint: {reason}"));
        Ok(json!({"exit": code.unwrap_or(137), "stdout": stdout, "stderr": stderr}))
    }

    /// Runs a command with `work` while answering what its sandbox asks at
    /// `socket`. Returns also where all that the command passes on came from.
    fn decide_files<T>(
        &self,
        permit: &Permit,
        chain: Option<&Chain>,
        socket: &Path,
        work: impl FnOnce() -> T,
    ) -> io::Result<(T, Accesses, Origin)> {
        let mut origin = Origin::of_argument(permit.provenance.as_ref(), "command");
        if self.config.network != NetworkPolicy::DenyAll {
            origin = origin.join(&Origin::untrusted("network"));
        }
        let listener = UnixListener::bind(socket)?;
        let decider = Decider {
            firewall: &self.firewall,
            files: &self.files,
            agent: &permit.request().agent_id,
            session: &permit.request().session_id,
            chain,
            risks: &self.risks,
        };
        self.files.start(&origin).map_err(io::Error::other)?;
        let (done, accesses) = thread::scope(|scope| {
            let decisions = scope.spawn(|| {
                let mut accesses = Accesses::default();
                let served =
                    listener.accept().and_then(|(asking, _)| decider.serve(&asking, &mut accesses));
                if let Err(error) = served {
                    eprintln!("agenttaint-gateway: files of a command: {error}");
                }
                accesses
            });
            let done = work();
            // Ends the wait for a sandbox that never asked.
            drop(UnixStream::connect(socket));
            (done, decisions.join())
        });
        let origin = self.files.finish(|path| self.digest(path)).map_err(io::Error::other)?;
        let accesses = accesses.map_err(|_| io::Error::other("the decisions on files failed"))?;
        Ok((done, accesses, origin))
    }

    fn digest(&self, path: &str) -> Option<String> {
        let file = self.open(path, OFlags::RDONLY).ok()?;
        sha256_of_file(file, FileAccess::MAX_BYTES).ok().flatten()
    }

    /// Opens a regular file. No part of the path may be a symbolic link, so the
    /// file is the one the decision was about.
    fn open(&self, path: &str, flags: OFlags) -> Result<File, String> {
        let failed = |e: io::Error| format!("cannot open {path}: {e}");
        let inner = Path::new(path).strip_prefix(&self.config.root).unwrap_or(Path::new(""));
        let mode = Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH;
        // Without NONBLOCK, opening a pipe could wait forever.
        let flags = flags | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
        let how = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS;
        let mode = if flags.contains(OFlags::CREATE) { mode } else { Mode::empty() };
        let file =
            File::from(openat2(&self.root, inner, flags, mode, how).map_err(|e| failed(e.into()))?);
        match file.metadata().map_err(failed)?.is_file() {
            true => Ok(file),
            false => Err(format!("{path} is not a regular file")),
        }
    }

    fn read(&self, path: &str) -> Result<Value, String> {
        let mut content = Vec::new();
        self.open(path, OFlags::RDONLY)?
            .take(MAX_CONTENT + 1)
            .read_to_end(&mut content)
            .map_err(|e| format!("cannot read {path}: {e}"))?;
        if content.len() as u64 > MAX_CONTENT {
            return Err(format!("{path} is larger than {MAX_CONTENT} bytes"));
        }
        let content = String::from_utf8(content).map_err(|_| format!("{path} is not text"))?;
        let origin = match self.config.files {
            Some(_) => Some(self.files.origin(path, &content)?),
            None => None,
        };
        self.observe(SourceKind::File, path, content.clone(), origin.as_ref())?;
        Ok(json!({ "content": content }))
    }

    fn write(&self, path: &str, content: &str) -> Result<Value, String> {
        let mut file = self.open(path, OFlags::WRONLY | OFlags::CREATE)?;
        file.set_len(0)
            .and_then(|()| file.write_all(content.as_bytes()))
            .map_err(|e| format!("cannot write {path}: {e}"))?;
        Ok(json!({ "written": content.len() }))
    }
}

/// What an agent is told about a refusal.
pub(crate) fn refusal(decision: &PolicyDecision) -> Value {
    let mut told = summary(decision);
    if let Some(told) = told.as_object_mut() {
        told.insert("explanation".into(), explain(decision).into());
    }
    json!({ "refused": told })
}

/// What the sandbox reported as refused, one JSON object per line, and how many
/// refusals are missing from it.
fn read_denials(file: impl Read) -> (Vec<Value>, u64) {
    let (mut denied, mut omitted) = (Vec::new(), 0);
    for line in BufReader::new(file).lines().map_while(Result::ok) {
        let mut line: Map<String, Value> = serde_json::from_str(&line).unwrap_or_default();
        match line.get("lost").and_then(Value::as_u64) {
            Some(lost) => omitted += lost,
            None if denied.len() < MAX_DENIALS => denied.extend(line.remove("denied")),
            // Other reports, such as the policy the kernel follows, are no denials.
            None => omitted += u64::from(line.contains_key("denied")),
        }
    }
    (denied, omitted)
}

/// What a program wrote, or `None` if that is too much. The pipe is closed then,
/// which ends a program that keeps writing, or else its time limit does.
fn drain(pipe: Option<impl Read>) -> Option<String> {
    let mut out = Vec::new();
    pipe?.take(MAX_CONTENT + 1).read_to_end(&mut out).ok()?;
    (out.len() as u64 <= MAX_CONTENT).then(|| String::from_utf8_lossy(&out).into_owned())
}
