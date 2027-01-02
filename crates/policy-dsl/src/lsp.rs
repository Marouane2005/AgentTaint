//! A language server: diagnostics, completion, hover and go to definition. A
//! program that can decide adds the simulation of decisions.

use crate::syntax::{self, Item, is_word};
use crate::{at, check, vocabulary};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{self, BufRead, ErrorKind, Write};
use std::ops::Range;

const MAX_MESSAGE: usize = 16 << 20;
const PARSE_ERROR: i32 = -32700;
const METHOD_NOT_FOUND: i32 = -32601;
const INVALID_PARAMS: i32 = -32602;
const REQUEST_FAILED: i32 = -32803;

/// The editor's command to simulate a decision.
pub const SIMULATE: &str = "agenttaint.simulate";
/// Starts a comment with one line of a sample.
const SAMPLE: &str = "// simulate:";

/// Simulates what the command's argument asks for, with the text of the open
/// policy that its `uri` names. Returns words for the user, and the result.
pub type Simulate<'a> = &'a dyn Fn(&Value, Option<&str>) -> Result<(String, Value), String>;

/// Serves one editor until it says `exit` or hangs up. Without `simulate`, there
/// is no such command.
pub fn serve(
    mut input: impl BufRead,
    mut output: impl Write,
    simulate: Option<Simulate>,
) -> io::Result<()> {
    let mut open: HashMap<String, String> = HashMap::new();
    while let Some(body) = read(&mut input)? {
        let Ok(message) = serde_json::from_slice::<Value>(&body) else {
            let error = json!({"code": PARSE_ERROR, "message": "not JSON"});
            write(&mut output, &json!({"jsonrpc": "2.0", "id": null, "error": error}))?;
            continue;
        };
        let method = at(&message, "/method").as_str().unwrap_or_default();
        let parameters = at(&message, "/params");
        let uri = at(parameters, "/textDocument/uri").as_str().unwrap_or_default();
        let Some(id) = message.get("id") else {
            let text = match method {
                "exit" => return Ok(()),
                "textDocument/didOpen" => at(parameters, "/textDocument/text"),
                "textDocument/didChange" => at(parameters, "/contentChanges/0/text"),
                "textDocument/didClose" => {
                    open.remove(uri);
                    continue;
                }
                _ => continue,
            };
            if let Some(text) = text.as_str() {
                open.insert(uri.to_owned(), text.to_owned());
                let shown = json!({"uri": uri, "diagnostics": diagnostics(text)});
                let method = "textDocument/publishDiagnostics";
                write(&mut output, &json!({"jsonrpc": "2.0", "method": method, "params": shown}))?;
            }
            continue;
        };
        // An answer to a question this server never asks.
        if method.is_empty() {
            continue;
        }
        let source = open.get(uri).map_or("", String::as_str);
        let offset = offset(source, at(parameters, "/position"));
        let result = match method {
            "initialize" => {
                let mut capabilities = json!({
                    // Changes come as the whole text.
                    "textDocumentSync": 1,
                    "completionProvider": {},
                    "hoverProvider": true,
                    "definitionProvider": true,
                });
                if let (Some(_), Some(more)) = (simulate, capabilities.as_object_mut()) {
                    more.insert("codeLensProvider".to_owned(), json!({}));
                    let commands = json!({ "commands": [SIMULATE] });
                    more.insert("executeCommandProvider".to_owned(), commands);
                }
                json!({
                    "serverInfo": {
                        "name": "agenttaint-policy",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "capabilities": capabilities,
                })
            }
            "shutdown" => Value::Null,
            "textDocument/completion" => completion(source),
            "textDocument/hover" => hover(source, offset),
            "textDocument/definition" => definition(source, offset).map_or(
                Value::Null,
                |(name, _)| json!({"uri": uri, "range": range(source, &name.at)}),
            ),
            "textDocument/codeLens" if simulate.is_some() => lenses(uri, source),
            _ => {
                let done = match simulate.filter(|_| method == "workspace/executeCommand") {
                    Some(simulate) => execute(simulate, parameters, &open),
                    None => Err((METHOD_NOT_FOUND, method.to_owned())),
                };
                match done {
                    Ok((text, result)) => {
                        // Editors do not show what a command returns.
                        let shown = json!({"type": 3, "message": text});
                        let method = "window/showMessage";
                        let shown = json!({"jsonrpc": "2.0", "method": method, "params": shown});
                        write(&mut output, &shown)?;
                        result
                    }
                    Err((code, message)) => {
                        let error = json!({"code": code, "message": message});
                        write(&mut output, &json!({"jsonrpc": "2.0", "id": id, "error": error}))?;
                        continue;
                    }
                }
            }
        };
        write(&mut output, &json!({"jsonrpc": "2.0", "id": id, "result": result}))?;
    }
    Ok(())
}

fn execute(
    simulate: Simulate,
    parameters: &Value,
    open: &HashMap<String, String>,
) -> Result<(String, Value), (i32, String)> {
    let command = at(parameters, "/command").as_str().unwrap_or_default();
    if command != SIMULATE {
        return Err((INVALID_PARAMS, format!("unknown command {command:?}")));
    }
    let asked = at(parameters, "/arguments/0");
    let text = match at(asked, "/uri").as_str() {
        Some(uri) => {
            let missing = || (INVALID_PARAMS, format!("{uri} is not open"));
            Some(open.get(uri).ok_or_else(missing)?.as_str())
        }
        None => None,
    };
    simulate(asked, text).map_err(|message| (REQUEST_FAILED, message))
}

/// A command above each sample: comments that follow each other, one message in
/// each.
fn lenses(uri: &str, source: &str) -> Value {
    let lines = source.lines().map(|line| line.trim_start().strip_prefix(SAMPLE).map(str::trim));
    let lines: Vec<_> = lines.enumerate().collect();
    let samples = lines.chunk_by(|(_, a), (_, b)| a.is_some() == b.is_some()).filter_map(|block| {
        let sample: Vec<&str> = block.iter().map(|(_, line)| *line).collect::<Option<_>>()?;
        let place = json!({"line": block.first()?.0, "character": 0});
        Some(json!({
            "range": {"start": place, "end": place},
            "command": {
                "title": "Simulate decision",
                "command": SIMULATE,
                "arguments": [{"uri": uri, "sample": sample}],
            },
        }))
    });
    samples.collect()
}

/// The next message, or `None` at the end.
fn read(input: &mut impl BufRead) -> io::Result<Option<Vec<u8>>> {
    let mut length = None;
    loop {
        let mut line = String::new();
        if input.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        match line.split_once(':') {
            Some((name, value)) if name.eq_ignore_ascii_case("content-length") => {
                length = value.trim().parse().ok().filter(|length| *length <= MAX_MESSAGE);
            }
            _ => {}
        }
    }
    let length =
        length.ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "no usable length"))?;
    let mut body = vec![0; length];
    input.read_exact(&mut body)?;
    Ok(Some(body))
}

fn write(output: &mut impl Write, message: &Value) -> io::Result<()> {
    let body = message.to_string();
    write!(output, "Content-Length: {}\r\n\r\n{body}", body.len())?;
    output.flush()
}

/// Editors count lines, and UTF-16 units within a line.
fn position(source: &str, offset: usize) -> Value {
    let before = source.get(..offset).unwrap_or(source);
    let line = before.rsplit('\n').next().unwrap_or_default();
    json!({"line": before.matches('\n').count(), "character": line.encode_utf16().count()})
}

fn range(source: &str, at: &Range<usize>) -> Value {
    json!({"start": position(source, at.start), "end": position(source, at.end)})
}

fn offset(source: &str, position: &Value) -> usize {
    let number = |name: &str| {
        at(position, &format!("/{name}")).as_u64().and_then(|n| usize::try_from(n).ok())
    };
    let (line, mut units) = (number("line").unwrap_or(0), number("character").unwrap_or(0));
    let start: usize = source.split_inclusive('\n').take(line).map(str::len).sum();
    let mut offset = start;
    for c in source.get(start..).unwrap_or_default().chars().take_while(|c| *c != '\n') {
        if units < c.len_utf16() {
            break;
        }
        units -= c.len_utf16();
        offset += c.len_utf8();
    }
    offset
}

fn diagnostics(source: &str) -> Value {
    let (_, found) = check(source);
    let shown = found.iter().map(|d| {
        json!({
            "range": range(source, &d.at),
            "severity": if d.is_warning { 2 } else { 1 },
            "source": "agenttaint-policy",
            "message": d.message,
        })
    });
    shown.collect()
}

fn word_at(source: &str, offset: usize) -> Range<usize> {
    let (before, after) = source.split_at_checked(offset).unwrap_or((source, ""));
    let start = before.trim_end_matches(is_word).len();
    start..source.len() - after.trim_start_matches(is_word).len()
}

/// The named condition at `offset`, with its text.
fn definition(source: &str, offset: usize) -> Option<(syntax::Word, String)> {
    let word = source.get(word_at(source, offset))?;
    syntax::parse(source).0.into_iter().find_map(|item| match item {
        Item::Let { ref name, .. } if name.text == word => {
            Some((name.clone(), item.to_string().trim_end().to_owned()))
        }
        _ => None,
    })
}

fn hover(source: &str, offset: usize) -> Value {
    let at = word_at(source, offset);
    let word = source.get(at.clone()).unwrap_or_default();
    let known = vocabulary::explain(word).map(str::to_owned);
    match known.or_else(|| definition(source, offset).map(|(_, text)| format!("`{text}`"))) {
        Some(about) => json!({
            "contents": {"kind": "markdown", "value": about},
            "range": range(source, &at),
        }),
        None => Value::Null,
    }
}

fn completion(source: &str) -> Value {
    let named = syntax::parse(source).0.into_iter().filter_map(|item| match item {
        Item::Let { ref name, .. } => Some((name.text.clone(), item.to_string())),
        Item::Rule(_) => None,
    });
    let known = vocabulary::all().map(|(name, about)| (name.to_owned(), about.to_owned()));
    let shown = named.chain(known);
    shown.map(|(label, about)| json!({"label": label, "documentation": about.trim_end()})).collect()
}
