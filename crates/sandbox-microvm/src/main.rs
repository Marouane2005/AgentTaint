//! Command line of the microVM sandbox.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("agenttaint-sandbox-microvm: needs Linux with KVM; refusing to run anything");
    ExitCode::from(125)
}

#[cfg(target_os = "linux")]
mod linux {
    use agent_os_contracts::{SandboxBackend, SandboxSpec};
    use agent_os_sandbox_microvm::{
        Ending, MachineConfig, MicrovmSandbox, STAGE_ARGUMENT, probe, stage_main,
    };
    use clap::{Parser, Subcommand};
    use std::error::Error;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    const MACHINE_VARIABLE: &str = "AGENTTAINT_MICROVM";

    /// Runs a program in a virtual machine of its own, with only the files,
    /// network and resources it was given. Needs `/dev/kvm`.
    ///
    /// Exits with the program's own code, 124 if it ran into its time limit,
    /// 137 if it was killed for another reason, and 125 if it was not run
    /// because the sandbox could not be set up.
    #[derive(Parser)]
    #[command(version)]
    struct Cli {
        #[command(subcommand)]
        command: Command,
        /// JSON file that says what machines are made of. Taken from the
        /// variable AGENTTAINT_MICROVM if left out.
        #[arg(long, global = true)]
        machine: Option<PathBuf>,
    }

    #[derive(Subcommand)]
    enum Command {
        /// Run the command of a sandbox spec. Its input and output are passed
        /// through.
        Run {
            /// JSON file with a `SandboxSpec`.
            #[arg(long)]
            spec: PathBuf,
        },
        /// Check that this host can enforce a spec, in a machine that is thrown
        /// away.
        Check {
            #[arg(long)]
            spec: PathBuf,
        },
        /// Store a started machine, from which others start faster. Name the
        /// folder as `snapshot` in the machine file afterwards.
        Snapshot {
            /// A folder that does not exist yet.
            folder: PathBuf,
            /// The largest `memory_bytes` and granted files it is for, in MiB.
            #[arg(long, default_value_t = 1024)]
            memory_mib: u64,
            #[arg(long, default_value_t = 1)]
            cpus: usize,
        },
        /// Print what this host has of what is needed, as JSON.
        Probe,
    }

    pub fn main() -> ExitCode {
        if std::env::args_os().nth(1).is_some_and(|first| first == STAGE_ARGUMENT) {
            return stage_main();
        }
        execute(Cli::parse()).unwrap_or_else(|error| {
            eprintln!("agenttaint-sandbox-microvm: {error}");
            ExitCode::from(125)
        })
    }

    fn execute(cli: Cli) -> Result<ExitCode, Box<dyn Error>> {
        let machine = cli.machine.or_else(|| std::env::var_os(MACHINE_VARIABLE).map(Into::into));
        let machine = machine
            .ok_or_else(|| format!("name the machine file with --machine or {MACHINE_VARIABLE}"))?;
        let machine = MachineConfig::load(&machine)?;
        let helper = std::env::current_exe()?;
        let (path, run) = match &cli.command {
            Command::Run { spec } => (spec, true),
            Command::Check { spec } => (spec, false),
            Command::Snapshot { folder, memory_mib, cpus } => {
                let memory = memory_mib.saturating_mul(1 << 20);
                let folder = std::path::absolute(folder)?;
                MicrovmSandbox::snapshot(&machine, &helper, *cpus, memory, &folder)?;
                return Ok(ExitCode::SUCCESS);
            }
            Command::Probe => {
                let found = probe(&machine);
                println!("{}", serde_json::to_string_pretty(&found)?);
                let complete = found.values().all(|support| support.available);
                return Ok(if complete { ExitCode::SUCCESS } else { ExitCode::FAILURE });
            }
        };
        let spec = read_spec(path)?;
        let mut sandbox = MicrovmSandbox::new(machine, helper);
        let id = sandbox.create(&spec)?;
        sandbox.constrain(&id)?;
        if !run {
            return Ok(ExitCode::SUCCESS);
        }
        Ok(match sandbox.run_to_end(&id)? {
            Ending::Exited(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
            Ending::Killed => ExitCode::from(137),
            Ending::TimedOut => ExitCode::from(124),
        })
    }

    fn read_spec(path: &Path) -> Result<SandboxSpec, Box<dyn Error>> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        serde_json::from_str(&text)
            .map_err(|e| format!("invalid sandbox spec in {}: {e}", path.display()).into())
    }
}
