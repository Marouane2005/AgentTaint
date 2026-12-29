//! `agenttaint-policy-ebpf`: says which rules of a policy the kernel enforces.

use agent_os_policy_backend_ebpf::compile_source;
use clap::Parser;
use std::path::PathBuf;
use std::process::ExitCode;

/// Says for each rule of a policy whether the kernel can enforce it inside
/// running programs, and why not. Needs no rights and changes nothing.
#[derive(Parser)]
#[command(version)]
struct Arguments {
    /// A policy in the language of `agenttaint-policy`.
    policy: PathBuf,
    /// The agent whose programs it is for, as in `agent is "..."`.
    #[arg(long, default_value = "agent")]
    agent: String,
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
    let rules = compile_source(&source, &arguments.agent).map_err(|e| format!("{name}:\n{e}"))?;
    for placement in rules.placements {
        let rule = placement.rule;
        if !placement.kernel.is_empty() {
            let actions: Vec<_> = placement.kernel.iter().map(|action| action.name()).collect();
            println!("{rule}: kernel: {}", actions.join(", "));
        }
        for left in placement.user_space {
            let action = left.action.map_or(String::new(), |action| format!("{}: ", action.name()));
            println!("{rule}: user space: {action}{}", left.reason);
        }
    }
    Ok(())
}
