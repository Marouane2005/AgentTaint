//! An editor's session with the language server.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Stdio};

/// Sends every message and returns what came back until the server ended.
fn session(messages: &[String]) -> Vec<Value> {
    let mut server = Command::new(env!("CARGO_BIN_EXE_agenttaint-policy"))
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = server.stdin.take().unwrap();
    for message in messages {
        write!(input, "Content-Length: {}\r\n\r\n{message}", message.len()).unwrap();
    }
    drop(input);
    let done = server.wait_with_output().unwrap();
    assert!(done.status.success());
    let mut rest = std::str::from_utf8(&done.stdout).unwrap();
    let mut out = Vec::new();
    while let Some((head, body)) = rest.split_once("\r\n\r\n") {
        let length: usize = head.strip_prefix("Content-Length: ").unwrap().parse().unwrap();
        out.push(serde_json::from_str(&body[..length]).unwrap());
        rest = &body[length..];
    }
    out
}

fn ask(id: u32, method: &str, line: u32, character: u32) -> String {
    let parameters = json!({
        "textDocument": {"uri": "file:///p.policy"},
        "position": {"line": line, "character": character},
    });
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": parameters}).to_string()
}

fn tell(method: &str, parameters: Value) -> String {
    json!({"jsonrpc": "2.0", "method": method, "params": parameters}).to_string()
}

#[test]
fn an_editor_gets_diagnostics_hover_definitions_and_completion() {
    // The first comment has a character of two UTF-16 units.
    let source = "// 𝕏\nlet outside = recipient is tainted;\n/* 𝕏 */ block x when outside;\n";
    let source = source.replace("/* 𝕏 */", "       ");
    let document = json!({"uri": "file:///p.policy", "text": source});
    let broken = "block \"𝕏\" when wrong;";
    let answers = session(&[
        ask(1, "initialize", 0, 0),
        tell("initialized", json!({})),
        tell("textDocument/didOpen", json!({ "textDocument": document })),
        ask(2, "textDocument/hover", 1, 16),
        ask(3, "textDocument/hover", 2, 25),
        ask(4, "textDocument/definition", 2, 23),
        ask(5, "textDocument/definition", 1, 16),
        ask(6, "textDocument/completion", 2, 0),
        ask(7, "textDocument/rename", 0, 0),
        "{".to_owned(),
        tell(
            "textDocument/didChange",
            json!({"textDocument": {"uri": "file:///p.policy"}, "contentChanges": [{"text": broken}]}),
        ),
        ask(8, "textDocument/hover", 9, 99),
        ask(9, "shutdown", 0, 0),
        tell("exit", Value::Null),
        ask(10, "shutdown", 0, 0),
    ]);
    assert_eq!(answers.len(), 12, "{answers:#?}");
    assert_eq!(answers[0]["result"]["capabilities"]["hoverProvider"], true);
    assert_eq!(answers[1]["params"]["diagnostics"], json!([]));
    assert_eq!(answers[2]["result"]["contents"]["value"], "Who a message goes to.");
    let named = &answers[3]["result"]["contents"]["value"];
    assert_eq!(named, "`let outside = recipient is tainted;`");
    let place = |line, from, to| json!({"start": {"line": line, "character": from}, "end": {"line": line, "character": to}});
    assert_eq!(answers[4]["result"], json!({"uri": "file:///p.policy", "range": place(1, 4, 11)}));
    assert_eq!(answers[5]["result"], Value::Null);
    let offered = answers[6]["result"].as_array().unwrap();
    for name in ["outside", "influenced", "every", "registrable_domain", "network"] {
        assert!(offered.iter().any(|o| o["label"] == name), "{name}");
    }
    assert_eq!(answers[7]["error"]["code"], -32601);
    assert_eq!(answers[8]["error"]["code"], -32700);
    let found = &answers[9]["params"]["diagnostics"][0];
    assert_eq!((&found["severity"], &found["range"]), (&json!(1), &place(0, 16, 21)));
    assert_eq!(answers[10]["result"], Value::Null);
}

#[test]
fn without_an_engine_there_is_no_simulation() {
    let run = json!({"command": "agenttaint.simulate", "arguments": [{"sample": ["{}"]}]});
    let run =
        json!({"jsonrpc": "2.0", "id": 3, "method": "workspace/executeCommand", "params": run});
    let answers = session(&[
        ask(1, "initialize", 0, 0),
        ask(2, "textDocument/codeLens", 0, 0),
        run.to_string(),
    ]);
    let offered = answers[0]["result"]["capabilities"].as_object().unwrap();
    assert!(!offered.contains_key("codeLensProvider"));
    assert!(!offered.contains_key("executeCommandProvider"));
    assert_eq!(
        (&answers[1]["error"]["code"], &answers[2]["error"]["code"]),
        (&json!(-32601), &json!(-32601))
    );
}
