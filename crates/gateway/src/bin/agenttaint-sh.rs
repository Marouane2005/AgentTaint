//! A shell for agents: `agenttaint-sh -c COMMAND` has the gateway decide on the
//! command and run it in its workspace, instead of running anything itself.

use agent_os_gateway::Chain;
use agent_os_gateway::workspace::ask;
use serde_json::{Map, Value, json};
use std::io::Write;
use std::process::ExitCode;

/// What a shell answers when it may not run a command.
const REFUSED: u8 = 126;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    // Agents also write `bash -lc`. Neither option changes what is run here.
    let command = match arguments.as_slice() {
        [option, command] if matches!(option.as_str(), "-c" | "-lc") => command,
        _ => return refuse("usage: agenttaint-sh -c COMMAND"),
    };
    let Some(socket) = std::env::var_os("AGENTTAINT_WORKSPACE") else {
        return refuse("AGENTTAINT_WORKSPACE does not name the gateway's socket");
    };
    let mut request = Map::new();
    request.insert("shell".to_owned(), json!({ "command": command }));
    // On the socket of several agents, this says which one asks.
    if let Some(file) = std::env::var_os("AGENTTAINT_CAPABILITY") {
        let text = std::fs::read_to_string(&file).unwrap_or_default();
        let Ok(chain) = serde_json::from_str::<Chain>(&text) else {
            return refuse("AGENTTAINT_CAPABILITY does not name a file with a capability");
        };
        request.insert("capability".to_owned(), json!(chain));
    }
    let answer = match ask(socket.as_ref(), &request.into()) {
        Ok(answer) => answer,
        Err(error) => return refuse(&format!("cannot reach the gateway: {error}")),
    };
    let text = |pointer: &str| answer.pointer(pointer).and_then(Value::as_str).unwrap_or_default();
    let Some(code) = answer.get("exit").and_then(Value::as_u64) else {
        return refuse(&format!("{}{}", text("/refused/explanation"), text("/error")));
    };
    let written = std::io::stdout()
        .write_all(text("/stdout").as_bytes())
        .and_then(|()| std::io::stderr().write_all(text("/stderr").as_bytes()));
    match written {
        Ok(()) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(_) => ExitCode::FAILURE,
    }
}

fn refuse(why: &str) -> ExitCode {
    eprintln!("agenttaint-sh: {why}");
    ExitCode::from(REFUSED)
}
