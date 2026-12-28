//! Process 1 of a microVM.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    agent_os_sandbox_microvm::guest_main()
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("agenttaint-microvm-guest: only runs as process 1 of a microVM");
    ExitCode::FAILURE
}
