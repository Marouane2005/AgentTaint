//! Runs commands and opens files for the agent, in one folder.
//!
//! The agent asks over a Unix socket, one JSON object per connection, and never
//! gets the folder itself: each request is decided like any other action, then
//! carried out here. Commands run in the process sandbox. What a command prints
//! or a file holds is registered before the agent sees it.

use crate::mcp::summary;
use crate::{Config, Gateway, McpFirewall, Outcome, WorkspaceConfig, explain};
use agent_os_contracts::{
    ActionRequest, ArgumentKind, ContractVersion, OperationKind, RiskTier, SandboxSpec, SourceKind,
    Trust, TypedArgument,
};
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{File, Permissions};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

/// Everything the agent reads stays in memory, so single answers are bounded.
const MAX_CONTENT: u64 = 1 << 20;
const MAX_REQUEST: u64 = 4 << 20;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 16;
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
        let (operation, arguments, risk) = request.action(root)?;
        let arguments: BTreeMap<_, _> = arguments
            .into_iter()
            .map(|(name, kind, value)| {
                (name.to_owned(), TypedArgument { kind, value: json!(value) })
            })
            .collect();
        let request = ActionRequest {
            contract_version: ContractVersion::CURRENT,
            agent_id: agent_id.to_owned(),
            session_id: session_id.to_owned(),
            operation,
            target: "workspace".to_owned(),
            arguments,
            declared_lineage: BTreeMap::new(),
            observed_inputs: Vec::new(),
        };
        Ok(self.authorize(request, risk, None))
    }
}

/// Creates the socket, readable and writable for this user only.
pub fn bind(path: &Path) -> io::Result<UnixListener> {
    if UnixStream::connect(path).is_ok() {
        return Err(io::Error::new(ErrorKind::AddrInUse, "another gateway uses it"));
    }
    // A socket that nobody answers was left behind. Anything else is not ours.
    if path.symlink_metadata().is_ok_and(|found| !found.file_type().is_socket()) {
        return Err(io::Error::new(ErrorKind::AlreadyExists, "it exists and is no socket"));
    }
    let folder = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    // Made in a private folder first, so that at no time others can connect.
    let private = tempfile::Builder::new()
        .prefix(".agenttaint")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(folder)?;
    let made = private.path().join("s");
    let listener = UnixListener::bind(&made)?;
    std::fs::set_permissions(&made, Permissions::from_mode(0o600))?;
    std::fs::rename(&made, path)?;
    Ok(listener)
}

/// Sends one request to the gateway behind `socket`.
pub fn ask(socket: &Path, request: &Value) -> io::Result<Value> {
    let mut stream = UnixStream::connect(socket)?;
    writeln!(stream, "{request}")?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer)?;
    serde_json::from_str(&answer).map_err(Into::into)
}

pub struct Workspace {
    firewall: Arc<Mutex<McpFirewall>>,
    config: WorkspaceConfig,
    root: OwnedFd,
    sandbox: PathBuf,
}

impl Workspace {
    /// `sandbox` is the `agenttaint-sandbox` program.
    pub fn new(
        config: &Config,
        firewall: Arc<Mutex<McpFirewall>>,
        sandbox: PathBuf,
    ) -> io::Result<Self> {
        let missing = || io::Error::new(ErrorKind::NotFound, "the configuration has no workspace");
        let config = config.workspace.clone().ok_or_else(missing)?;
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let root = openat2(CWD, &config.root, flags, Mode::empty(), ResolveFlags::NO_SYMLINKS)?;
        Ok(Self { firewall, config, root, sandbox })
    }

    pub fn serve(self, listener: &UnixListener) -> io::Result<()> {
        let this = Arc::new(self);
        let open = Arc::new(AtomicUsize::new(0));
        for stream in listener.incoming() {
            let stream = stream?;
            if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                open.fetch_sub(1, Ordering::SeqCst);
                answer(&stream, &json!({"error": "too many requests at once"}));
                continue;
            }
            let (this, open) = (Arc::clone(&this), Arc::clone(&open));
            thread::spawn(move || {
                let reply = read_request(&stream).and_then(|request| this.handle(&request));
                answer(&stream, &reply.unwrap_or_else(|error| json!({ "error": error })));
                open.fetch_sub(1, Ordering::SeqCst);
            });
        }
        Ok(())
    }

    fn firewall(&self) -> Result<MutexGuard<'_, McpFirewall>, String> {
        self.firewall.lock().map_err(|_| "the firewall failed".to_owned())
    }

    fn handle(&self, request: &Request) -> Result<Value, String> {
        let outcome = {
            let mut firewall = self.firewall()?;
            let (agent, session) =
                (firewall.agent_id().to_owned(), firewall.session_id().to_owned());
            firewall.gateway().authorize_workspace(&agent, &session, &self.config.root, request)?
        };
        let permit = match outcome {
            Outcome::Released(permit) => permit,
            refused => {
                let mut told = summary(refused.decision());
                if let Some(told) = told.as_object_mut() {
                    told.insert("explanation".into(), explain(refused.decision()).into());
                }
                return Ok(json!({ "refused": told }));
            }
        };
        // Carried out from the permit, not from what the agent wrote.
        let argument = |name: &str| {
            let value = permit.request().arguments.get(name).and_then(|a| a.value.as_str());
            value.ok_or_else(|| format!("the permit has no {name}"))
        };
        match permit.request().operation {
            OperationKind::ShellExec => {
                // The agent that was allowed to, which a capability can name.
                let agent = &permit.request().agent_id;
                self.run(agent, argument("command")?, argument("working_dir")?)
            }
            OperationKind::FileOpen => self.read(argument("path")?),
            OperationKind::FileWrite => self.write(argument("path")?, argument("content")?),
            _ => Err("the permit is for something else".to_owned()),
        }
    }

    fn observe(&self, source: SourceKind, origin: &str, content: String) -> Result<(), String> {
        let mut firewall = self.firewall()?;
        let session = firewall.session_id().to_owned();
        let kept = firewall.gateway().observe(&session, source, Trust::Untrusted, origin, content);
        kept.map(drop).map_err(|_| "the answer is withheld: it could not be recorded".to_owned())
    }

    fn run(&self, agent: &str, command: &str, working_dir: &str) -> Result<Value, String> {
        let session_id = self.firewall()?.session_id().to_owned();
        let spec = SandboxSpec {
            contract_version: ContractVersion::CURRENT,
            agent_id: agent.to_owned(),
            session_id,
            command: ["/bin/sh", "-c", command].map(str::to_owned).to_vec(),
            working_dir: working_dir.into(),
            environment: self.config.environment.clone(),
            read_only_paths: self.config.read_only_paths.clone(),
            writable_paths: vec![self.config.root.clone()],
            network: self.config.network.clone(),
            limits: self.config.limits.clone(),
        };
        let failed = |e: io::Error| format!("the command was not run: {e}");
        let mut file = tempfile::NamedTempFile::new().map_err(failed)?;
        serde_json::to_writer(&mut file, &spec).map_err(|e| failed(e.into()))?;
        let mut child = Command::new(&self.sandbox)
            .args(["run", "--spec"])
            .arg(file.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(failed)?;
        let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
        let errors = thread::spawn(|| drain(stderr));
        let (stdout, stderr) = (drain(stdout), errors.join().unwrap_or_default());
        let code = child.wait().map_err(failed)?.code();
        let (Some(stdout), Some(stderr)) = (stdout, stderr) else {
            return Err(format!("the command wrote more than {MAX_CONTENT} bytes"));
        };
        self.observe(SourceKind::ToolResult, "shell", format!("{stdout}\n{stderr}"))?;
        if code == Some(NOT_RUN) {
            return Err(format!("the command was not run: {}", stderr.trim()));
        }
        Ok(json!({"exit": code.unwrap_or(137), "stdout": stdout, "stderr": stderr}))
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
        self.observe(SourceKind::File, path, content.clone())?;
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

fn read_request(stream: &UnixStream) -> Result<Request, String> {
    let mut line = String::new();
    stream.set_read_timeout(Some(REQUEST_TIMEOUT)).map_err(|e| e.to_string())?;
    BufReader::new(stream.take(MAX_REQUEST)).read_line(&mut line).map_err(|e| e.to_string())?;
    match line.ends_with('\n') {
        true => serde_json::from_str(&line).map_err(|e| format!("malformed request: {e}")),
        false => Err("the request is incomplete or too large".to_owned()),
    }
}

/// A client that went away does not need its answer.
fn answer(mut stream: &UnixStream, reply: &Value) {
    let _ = stream.set_write_timeout(Some(REQUEST_TIMEOUT));
    let _ = stream.write_all(reply.to_string().as_bytes());
}

/// What a program wrote, or `None` if that is too much. The pipe is closed then,
/// which ends a program that keeps writing, or else its time limit does.
fn drain(pipe: Option<impl Read>) -> Option<String> {
    let mut out = Vec::new();
    pipe?.take(MAX_CONTENT + 1).read_to_end(&mut out).ok()?;
    (out.len() as u64 <= MAX_CONTENT).then(|| String::from_utf8_lossy(&out).into_owned())
}
