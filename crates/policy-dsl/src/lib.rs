//! A small language for the gateway's policies. It names what the taint engine
//! knows about an action, refuses rules that would let untrusted input through
//! unsaid, and compiles to Cedar.
//!
//! source → [`syntax`] → [`check()`] → [`ir`] → optimizer → Cedar. There are no loops and no
//! recursion, and the size of every rule is bounded.

mod check;
pub mod ir;
pub mod lsp;
mod migrate;
mod opt;
pub mod syntax;
mod vocabulary;

pub use check::check;
pub use migrate::migrate;

use std::fmt::Write;
use std::ops::Range;

/// The value at a JSON pointer, or null.
fn at<'a>(json: &'a serde_json::Value, pointer: &str) -> &'a serde_json::Value {
    static NULL: serde_json::Value = serde_json::Value::Null;
    json.pointer(pointer).unwrap_or(&NULL)
}

/// Something to tell the author, with its place in the source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub at: Range<usize>,
    pub message: String,
    /// The policy means what it says, but probably not what was meant.
    pub is_warning: bool,
}

impl Diagnostic {
    pub(crate) fn error(at: &Range<usize>, message: impl Into<String>) -> Self {
        Self { at: at.clone(), message: message.into(), is_warning: false }
    }
}

/// Compiles a policy to Cedar. The error lists every mistake as `line:column`.
pub fn compile(source: &str) -> Result<String, String> {
    let (policy, found) = check(source);
    match policy {
        Some(policy) => Ok(policy.optimized().to_cedar()),
        None => Err(render(source, &found)),
    }
}

/// One line for each diagnostic, as `line:column: message`.
pub fn render(source: &str, diagnostics: &[Diagnostic]) -> String {
    let mut out = String::new();
    for found in diagnostics {
        let before = source.get(..found.at.start).unwrap_or(source);
        let line = before.matches('\n').count() + 1;
        let column = before.chars().rev().take_while(|c| *c != '\n').count() + 1;
        let kind = if found.is_warning { "warning: " } else { "" };
        let _ = writeln!(out, "{line}:{column}: {kind}{}", found.message);
    }
    out
}
