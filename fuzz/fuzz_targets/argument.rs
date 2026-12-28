//! URLs, paths, commands and the other arguments that are taken apart.
#![no_main]

use agent_os_contracts::*;
use agent_os_taint_engine::{TaintEngine, classify_argument};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

const KINDS: [&str; 7] =
    ["url", "path", "command", "recipient", "opaque_identifier", "content", "structured"];

fuzz_target!(|input: (u8, bool, &str)| {
    let (kind, copied, text) = input;
    let kind = KINDS.get(usize::from(kind)).and_then(|k| serde_json::from_value(json!(k)).ok());
    let value: Value = serde_json::from_str(text).unwrap_or_else(|_| json!(text));
    let kind = kind.unwrap_or_else(|| classify_argument("value", &value));
    let mut engine = TaintEngine::new(&["*@corp.example".into()], 1 << 20).unwrap();
    if copied {
        let input = ObservedInput {
            contract_version: ContractVersion::CURRENT,
            session_id: "s".into(),
            source: SourceKind::ToolResult,
            trust: Trust::Untrusted,
            origin: "page".into(),
            content: text.into(),
        };
        engine.observe(&input).unwrap();
    }
    let request = ActionRequest {
        contract_version: ContractVersion::CURRENT,
        agent_id: "agent".into(),
        session_id: "s".into(),
        operation: OperationKind::McpTool,
        target: "tool".into(),
        arguments: [("value".to_owned(), TypedArgument { kind, value })].into(),
        declared_lineage: Default::default(),
        observed_inputs: Vec::new(),
    };
    let Ok(report) = engine.analyze(&request) else { return };
    let argument = &report.arguments["value"];
    // Only the allowlist is trusted here.
    if !text.to_lowercase().contains("corp.example") {
        for span in argument.sub_spans.iter().filter(|s| s.span.critical) {
            assert_ne!(span.label, TaintLabel::Known, "{span:?}");
        }
    }
    assert_eq!(report, engine.analyze(&request).unwrap());
});
