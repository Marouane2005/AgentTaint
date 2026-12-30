//! Checks, compiles and migrates policies, and helps editors write them.

use agent_os_policy_dsl::{check, compile, lsp, migrate, render};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Policies for the AgentTaint Gateway.
#[derive(Parser)]
#[command(version)]
struct Arguments {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print mistakes and warnings. Exits with 1 if there are mistakes.
    Check {
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Print the Cedar policies that a policy compiles to.
    Compile { file: PathBuf },
    /// Print Cedar policies in this language. They decide the same.
    Migrate { file: PathBuf },
    /// Serve an editor over stdin and stdout, as a language server.
    /// `agenttaint-gateway lsp` does the same and also simulates decisions.
    Lsp,
}

fn main() -> ExitCode {
    let done = match Arguments::parse().command {
        Command::Check { files } => {
            let results: Vec<_> = files.iter().map(|file| check_file(file)).collect();
            results.into_iter().collect()
        }
        Command::Compile { file } => convert(&file, compile),
        Command::Migrate { file } => convert(&file, migrate),
        Command::Lsp => {
            lsp::serve(std::io::stdin().lock(), std::io::stdout(), None).map_err(|e| e.to_string())
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            if !message.is_empty() {
                eprintln!("{}", message.trim_end());
            }
            ExitCode::FAILURE
        }
    }
}

fn read(file: &Path) -> Result<String, String> {
    std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))
}

fn check_file(file: &Path) -> Result<(), String> {
    let source = read(file)?;
    let (policy, found) = check(&source);
    for line in render(&source, &found).lines() {
        eprintln!("{}:{line}", file.display());
    }
    policy.map(|_| ()).ok_or_else(String::new)
}

fn convert(file: &Path, how: fn(&str) -> Result<String, String>) -> Result<(), String> {
    let text = how(&read(file)?).map_err(|e| format!("{}:\n{e}", file.display()))?;
    print!("{text}");
    Ok(())
}
