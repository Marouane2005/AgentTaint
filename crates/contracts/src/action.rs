use crate::{ContractVersion, SpanId, canonical_json, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    McpTool,
    HttpRequest,
    ShellExec,
    FileOpen,
    FileWrite,
    IpcSend,
    /// Starting another agent. The target is its name.
    AgentSpawn,
}

/// How damaging a wrongly released action is. Ordered: `Low < Medium < High`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    Low,
    Medium,
    High,
}

/// What an argument means to the sink that receives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgumentKind {
    Url,
    Host,
    Path,
    Command,
    Recipient,
    /// An exact value that is sensitive as a whole: account, credential, id.
    Opaque,
    /// Free text or data. Not a destination by itself.
    Content,
}

impl ArgumentKind {
    pub fn is_sensitive(self) -> bool {
        self != Self::Content
    }
}

/// A tool call exactly as a protocol carried it, before normalisation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub name: String,
    #[serde(default)]
    pub arguments: Map<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TypedArgument {
    pub kind: ArgumentKind,
    pub value: Value,
}

/// The canonical form of every mediated action.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActionRequest {
    pub contract_version: ContractVersion,
    pub agent_id: String,
    pub session_id: String,
    pub operation: OperationKind,
    /// Tool name, HTTP method or equivalent.
    pub target: String,
    pub arguments: BTreeMap<String, TypedArgument>,
    /// Lineage claimed by the agent: argument name to source spans. A claim can
    /// add taint; it is never accepted as proof of a trusted origin.
    #[serde(default)]
    pub declared_lineage: BTreeMap<String, Vec<SpanId>>,
    /// Inputs known to have reached the agent before this action.
    #[serde(default)]
    pub observed_inputs: Vec<SpanId>,
}

impl ActionRequest {
    /// Digest of what would be executed. Approvals bind to it, so it covers
    /// identity, target and exact argument values but not lineage claims.
    pub fn digest(&self) -> String {
        let arguments: Map<String, Value> =
            self.arguments.iter().map(|(name, arg)| (name.clone(), arg.value.clone())).collect();
        sha256_hex(canonical_json(&json!({
            "agent": self.agent_id,
            "session": self.session_id,
            "operation": self.operation,
            "target": self.target,
            "arguments": arguments,
        })))
    }
}
