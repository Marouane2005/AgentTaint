//! Command line of the process sandbox with kernel programs around it.

use std::process::ExitCode;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() -> ExitCode {
    linux::main()
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() -> ExitCode {
    eprintln!("agenttaint-sandbox-ebpf: needs Linux on x86-64; refusing to run anything");
    ExitCode::from(125)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux {
    use agent_os_contracts::{SandboxBackend, SandboxSpec};
    use agent_os_sandbox_ebpf::{EbpfSandbox, Reporter, STAGE_ARGUMENT, User, stage_main};
    use clap::{Parser, Subcommand};
    use std::error::Error;
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    /// Runs a program in the process sandbox, with a second layer of file and
    /// network rules enforced by kernel programs. Needs root, which the program
    /// does not get.
    ///
    /// Exits with the program's own code, 137 if it was killed, and 125 if it
    /// was not run because the sandbox could not be set up.
    #[derive(Parser)]
    #[command(version)]
    struct Cli {
        #[command(subcommand)]
        command: Command,
        /// User to run the program as. Taken from sudo if left out.
        #[arg(long, global = true, value_name = "UID:GID", value_parser = parse_user)]
        user: Option<User>,
        /// The `agenttaint-sandbox` program. Expected next to this one if left
        /// out.
        #[arg(long, global = true)]
        process_sandbox: Option<PathBuf>,
        /// Policy in the language of `agenttaint-policy`. The kernel enforces
        /// the rules it can decide, and says which these are. To change them
        /// while the program runs, move another file to this name.
        #[arg(long, global = true)]
        policy: Option<PathBuf>,
    }

    #[derive(Subcommand)]
    enum Command {
        /// Run the command of a sandbox spec. Its input and output are passed
        /// through.
        Run {
            /// JSON file with a `SandboxSpec`.
            #[arg(long)]
            spec: PathBuf,
            /// Append what was refused, and which policy holds, to this file, one
            /// JSON object per line. Goes to standard error if left out.
            #[arg(long)]
            denials: Option<PathBuf>,
        },
        /// Check that this host can enforce a spec, without running it.
        Check {
            #[arg(long)]
            spec: PathBuf,
        },
    }

    pub fn main() -> ExitCode {
        let arguments: Vec<String> =
            std::env::args_os().map(|a| a.to_string_lossy().into_owned()).collect();
        if let [_, first, rest @ ..] = arguments.as_slice() {
            if first == STAGE_ARGUMENT {
                return stage_main(rest);
            }
        }
        execute(Cli::parse()).unwrap_or_else(|error| {
            eprintln!("agenttaint-sandbox-ebpf: {error}");
            ExitCode::from(125)
        })
    }

    fn execute(cli: Cli) -> Result<ExitCode, Box<dyn Error>> {
        let (path, denials, run) = match &cli.command {
            Command::Run { spec, denials } => (spec, denials.as_deref(), true),
            Command::Check { spec } => (spec, None, false),
        };
        let spec = read_spec(path)?;
        let user = cli.user.map_or_else(user_of_sudo, Ok)?;
        let helper = std::env::current_exe()?;
        let process_sandbox =
            cli.process_sandbox.unwrap_or_else(|| helper.with_file_name("agenttaint-sandbox"));
        let mut sandbox = EbpfSandbox::new(process_sandbox, helper, user, reporter(denials)?);
        if let Some(policy) = cli.policy {
            sandbox = sandbox.with_policy(policy);
        }
        let id = sandbox.create(&spec)?;
        sandbox.constrain(&id)?;
        if !run {
            return Ok(ExitCode::SUCCESS);
        }
        let exit = sandbox.run(&id)?;
        Ok(ExitCode::from(exit.code.map_or(137, |code| u8::try_from(code).unwrap_or(1))))
    }

    fn reporter(denials: Option<&Path>) -> Result<Reporter, Box<dyn Error>> {
        let mut out: Box<dyn Write + Send> = match denials {
            Some(path) => Box::new(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .map_err(|e| format!("cannot write to {}: {e}", path.display()))?,
            ),
            None => Box::new(std::io::stderr()),
        };
        Ok(Box::new(move |report| {
            // One write per line, so that several sandboxes can share a file.
            let line = serde_json::to_string(report).unwrap_or_default() + "\n";
            if let Err(e) = out.write_all(line.as_bytes()) {
                eprintln!("agenttaint-sandbox-ebpf: cannot report {}: {e}", line.trim());
            }
        }))
    }

    fn user_of_sudo() -> Result<User, String> {
        let read = |name| std::env::var(name).ok();
        let (Some(uid), Some(gid)) = (read("SUDO_UID"), read("SUDO_GID")) else {
            return Err("start this with sudo, or say with --user who runs the program".into());
        };
        parse_user(&format!("{uid}:{gid}"))
    }

    fn parse_user(text: &str) -> Result<User, String> {
        text.split_once(':')
            .and_then(|(uid, gid)| Some(User { uid: uid.parse().ok()?, gid: gid.parse().ok()? }))
            .ok_or_else(|| format!("{text:?} is not UID:GID"))
    }

    fn read_spec(path: &Path) -> Result<SandboxSpec, Box<dyn Error>> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        serde_json::from_str(&text)
            .map_err(|e| format!("invalid sandbox spec in {}: {e}", path.display()).into())
    }
}
