//! A language server: diagnostics, completion, hover and go to definition.

use crate::syntax::{self, Item, is_word};
use crate::{at, check, vocabulary};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{self, BufRead, ErrorKind, Write};
use std::ops::Range;

const MAX_MESSAGE: usize = 16 << 20;
const PARSE_ERROR: i32 = -32700;
const METHOD_NOT_FOUND: i32 = -32601;

/// Serves one editor until it says `exit` or hangs up.
pub fn serve(mut input: impl BufRead, mut output: impl Write) -> io::Result<()> {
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
            "initialize" => json!({
                "serverInfo": {"name": "agenttaint-policy", "version": env!("CARGO_PKG_VERSION")},
                "capabilities": {
                    // Changes come as the whole text.
                    "textDocumentSync": 1,
                    "completionProvider": {},
                    "hoverProvider": true,
                    "definitionProvider": true,
                },
            }),
            "shutdown" => Value::Null,
            "textDocument/completion" => completion(source),
            "textDocument/hover" => hover(source, offset),
            "textDocument/definition" => definition(source, offset).map_or(
                Value::Null,
                |(name, _)| json!({"uri": uri, "range": range(source, &name.at)}),
            ),
            _ => {
                let error = json!({"code": METHOD_NOT_FOUND, "message": method});
                write(&mut output, &json!({"jsonrpc": "2.0", "id": id, "error": error}))?;
                continue;
            }
        };
        write(&mut output, &json!({"jsonrpc": "2.0", "id": id, "result": result}))?;
    }
    Ok(())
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
