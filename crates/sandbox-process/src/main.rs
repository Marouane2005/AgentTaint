//! Command line of the process sandbox.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("agenttaint-sandbox: needs Linux; refusing to run anything without a sandbox");
    ExitCode::from(125)
}

#[cfg(target_os = "linux")]
mod linux {
    use agent_os_contracts::{SandboxBackend, SandboxSpec};
    use agent_os_sandbox_process::{
        Ending, Mediation, ProcessSandbox, STAGE_ARGUMENT, probe, rules, stage_main,
    };
    use clap::{Args, Parser, Subcommand};
    use std::error::Error;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    /// Runs a program with only the files, network and resources it was given.
    ///
    /// Exits with the program's own code, 124 if it ran into its time limit,
    /// 137 if it was killed for another reason, and 125 if it was not run
    /// because the sandbox could not be set up.
    #[derive(Parser)]
    #[command(version)]
    struct Cli {
        #[command(subcommand)]
        command: Command,
    }

    #[derive(Subcommand)]
    enum Command {
        /// Run the command of a sandbox spec. Its input and output are passed
        /// through.
        Run {
            /// JSON file with a `SandboxSpec`.
            #[arg(long)]
            spec: PathBuf,
            #[command(flatten)]
            files: Files,
        },
        /// Check that this host can enforce a spec, without running it.
        Check {
            #[arg(long)]
            spec: PathBuf,
            #[command(flatten)]
            files: Files,
        },
        /// Print the rules that a spec leads to, as JSON.
        Rules {
            #[arg(long)]
            spec: PathBuf,
        },
        /// Print which kernel features this host has, as JSON.
        Probe,
    }

    #[derive(Args)]
    struct Files {
        /// Ask at this Unix socket before the program opens, creates, renames
        /// or removes a file that the spec grants. `check` does not connect.
        #[arg(long, value_name = "SOCKET")]
        files: Option<PathBuf>,
        /// With --files: a folder in the read-only paths with programs, which
        /// are started and read without asking. Can be given more than once.
        #[arg(long = "programs", value_name = "FOLDER", requires = "files")]
        programs: Vec<PathBuf>,
    }

    pub fn main() -> ExitCode {
        let arguments: Vec<String> =
            std::env::args_os().map(|a| a.to_string_lossy().into_owned()).collect();
        if let [_, first, rest @ ..] = arguments.as_slice() {
            if first == STAGE_ARGUMENT {
                return stage_main(rest);
            }
        }
        execute(Cli::parse().command).unwrap_or_else(|error| {
            eprintln!("agenttaint-sandbox: {error}");
            ExitCode::from(125)
        })
    }

    fn execute(command: Command) -> Result<ExitCode, Box<dyn Error>> {
        let helper = std::env::current_exe()?;
        let (path, files, run) = match command {
            Command::Run { spec, files } => (spec, files, true),
            Command::Check { spec, files } => (spec, files, false),
            Command::Rules { spec } => {
                println!("{}", serde_json::to_string_pretty(&rules(&read_spec(&spec)?)?)?);
                return Ok(ExitCode::SUCCESS);
            }
            Command::Probe => {
                println!("{}", serde_json::to_string_pretty(&probe(&helper))?);
                return Ok(ExitCode::SUCCESS);
            }
        };
        let spec = read_spec(&path)?;
        let mut sandbox = ProcessSandbox::new(helper);
        if let Some(socket) = files.files {
            sandbox = sandbox.with_mediation(Mediation { socket, programs: files.programs });
        }
        let id = sandbox.create(&spec)?;
        sandbox.constrain(&id)?;
        if !run {
            return Ok(ExitCode::SUCCESS);
        }
        Ok(match sandbox.run_to_end(&id)? {
            Ending::Exited(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
            Ending::Killed => ExitCode::from(137),
            Ending::TimedOut => {
                eprintln!("agenttaint-sandbox: killed after {} ms", spec.limits.wall_clock_ms);
                ExitCode::from(124)
            }
        })
    }

    fn read_spec(path: &Path) -> Result<SandboxSpec, Box<dyn Error>> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        serde_json::from_str(&text)
            .map_err(|e| format!("invalid sandbox spec in {}: {e}", path.display()).into())
    }
}
