//! `agenttaint-policy-wasm`: compiles a policy file to a WebAssembly module.

use agent_os_policy_backend_wasm::compile;
use agent_os_policy_dsl::{check, render};
use clap::Parser;
use std::path::PathBuf;
use std::process::ExitCode;

/// Compiles a policy to a WebAssembly module that needs nothing from its host.
#[derive(Parser)]
#[command(version)]
struct Arguments {
    /// A policy in the language of `agenttaint-policy`.
    policy: PathBuf,
    /// Where the module goes.
    #[arg(short, long)]
    output: PathBuf,
}

fn main() -> ExitCode {
    match run(&Arguments::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{}", message.trim_end());
            ExitCode::FAILURE
        }
    }
}

fn run(arguments: &Arguments) -> Result<(), String> {
    let name = arguments.policy.display();
    let source = std::fs::read_to_string(&arguments.policy).map_err(|e| format!("{name}: {e}"))?;
    let (policy, found) = check(&source);
    for line in render(&source, &found).lines() {
        eprintln!("{name}:{line}");
    }
    let policy = policy.ok_or("nothing was written")?;
    let module = compile(&policy).map_err(|e| format!("{name}: {e}"))?;
    let output = arguments.output.display();
    std::fs::write(&arguments.output, module).map_err(|e| format!("{output}: {e}"))
}
