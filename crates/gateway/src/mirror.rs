//! MCP 2026-07-28 repeats parts of a request in HTTP headers, for whatever
//! routes by them. They are written here from the message that was checked,
//! never taken from the client: a header that differs would be an argument
//! nobody decided on.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use std::collections::BTreeMap;

pub(crate) const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";

/// Whether a request belongs to a revision without a handshake. Those name
/// their version in every request.
pub(crate) fn is_self_contained(params: &Value) -> bool {
    params.get("_meta").is_some_and(|meta| meta.get(META_VERSION).is_some())
}

/// Which arguments of which tool a server wants to see as headers.
#[derive(Default)]
pub(crate) struct Mirror {
    /// By tool: the path to the argument, and the name of its header.
    tools: BTreeMap<String, Vec<(Vec<String>, String)>>,
}

impl Mirror {
    /// Takes over what a `tools/list` result says.
    pub(crate) fn learn(&mut self, result: &Value) {
        for tool in result.get("tools").and_then(Value::as_array).into_iter().flatten() {
            let Some(name) = tool.get("name").and_then(Value::as_str) else { continue };
            let mut found = Vec::new();
            if let Some(schema) = tool.get("inputSchema") {
                collect(schema, &mut Vec::new(), &mut found);
            }
            match found.is_empty() {
                true => self.tools.remove(name),
                false => self.tools.insert(name.to_owned(), found),
            };
        }
    }

    /// The headers for a request. None for older revisions, which have no such
    /// headers.
    pub(crate) fn headers(&self, message: &Value) -> Vec<(String, String)> {
        let params = message.get("params").unwrap_or(&Value::Null);
        let Some(method) = message.get("method").and_then(Value::as_str) else { return Vec::new() };
        if !is_self_contained(params) {
            return Vec::new();
        }
        let mut headers = vec![("mcp-method".to_owned(), encoded(method))];
        let key = if method == "resources/read" { "uri" } else { "name" };
        let named = matches!(method, "tools/call" | "resources/read" | "prompts/get");
        let name = params.get(key).and_then(Value::as_str).filter(|_| named);
        headers.extend(name.map(|name| ("mcp-name".to_owned(), encoded(name))));
        let wanted = name.filter(|_| method == "tools/call").and_then(|name| self.tools.get(name));
        for (path, header) in wanted.into_iter().flatten() {
            let arguments = params.get("arguments").unwrap_or(&Value::Null);
            let text = match path.iter().try_fold(arguments, |at, key| at.get(key)) {
                Some(Value::String(text)) => text.clone(),
                Some(Value::Number(number)) => number.to_string(),
                Some(Value::Bool(flag)) => flag.to_string(),
                _ => continue,
            };
            headers.push((format!("mcp-param-{header}"), encoded(&text)));
        }
        headers
    }
}

/// Finds the properties with an `x-mcp-header`. Only those that every call has
/// in the same place can have one.
fn collect(schema: &Value, path: &mut Vec<String>, found: &mut Vec<(Vec<String>, String)>) {
    let header = schema.get("x-mcp-header").and_then(Value::as_str).filter(|h| is_token(h));
    let kind = schema.get("type").and_then(Value::as_str);
    if let (Some(header), Some("string" | "integer" | "boolean")) = (header, kind) {
        found.push((path.clone(), header.to_ascii_lowercase()));
    }
    let properties = schema.get("properties").and_then(Value::as_object);
    for (name, schema) in properties.into_iter().flatten() {
        path.push(name.clone());
        collect(schema, path, found);
        path.pop();
    }
}

fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// A value as it may stand in a header: as it is, or marked as Base64.
fn encoded(text: &str) -> String {
    let plain = !text.is_empty()
        && text.trim() == text
        && text.bytes().all(|b| (b' '..=b'~').contains(&b))
        && !text.starts_with("=?base64?");
    match plain {
        true => text.to_owned(),
        false => format!("=?base64?{}?=", STANDARD.encode(text)),
    }
}
