use crate::ContractVersion;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub type SpanId = String;

/// How well the origin of a value is established. The derived order is the
/// lattice order: `Unknown < Inferred < Known`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum TaintLabel {
    Unknown,
    Inferred,
    Known,
}

impl TaintLabel {
    /// Combining values keeps the least trusted label, so no combination can
    /// ever be more trusted than its inputs.
    #[must_use]
    pub fn join(self, other: Self) -> Self {
        self.min(other)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// The agent declared the source span.
    Declared,
    /// The exact value was seen in content from a trusted channel.
    Observed,
    /// The value lies inside a scope configured by the operator.
    TrustedScope,
    Lexical,
    Structural,
    /// Found only after decoding (percent, base64, hex) or de-obfuscation.
    Encoded,
    Semantic,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    UserInstruction,
    TrustedConfig,
    ToolResult,
    /// Tool names, descriptions and schemas supplied by a server.
    ToolMetadata,
    RetrievedDocument,
    Email,
    WebPage,
    File,
    AgentMessage,
    Environment,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    Trusted,
    Untrusted,
}

/// Content that reached the agent and may influence later actions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedInput {
    pub contract_version: ContractVersion,
    pub session_id: String,
    pub source: SourceKind,
    pub trust: Trust,
    /// Where it came from, for explanations (tool name, URL).
    pub origin: String,
    pub content: String,
}

/// A message from one agent to another, as the recipient gets it. The text is
/// untrusted whatever the label says: that tells where it came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentMessage {
    pub contract_version: ContractVersion,
    pub session_id: String,
    pub sender: String,
    pub recipient: String,
    pub text: String,
    /// The span the text is registered as.
    pub span_id: SpanId,
    pub label: TaintLabel,
    /// Untrusted content influenced the text.
    pub tainted: bool,
    /// The untrusted spans it traces to.
    pub source_span_ids: BTreeSet<SpanId>,
}

/// The structural part of an argument a sub-span covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpanRole {
    Scheme,
    Userinfo,
    RegistrableDomain,
    Subdomain,
    Port,
    PathSegment,
    QueryKey,
    QueryValue,
    Fragment,
    Executable,
    EnvAssignment,
    Flag,
    Operand,
    /// Target of a shell redirection.
    RedirectFile,
    /// Command, process or variable substitution, or inline interpreter code.
    Substitution,
    PathRoot,
    /// The raw path climbs with `..`, in any encoding.
    PathTraversal,
    Recipient,
    Opaque,
    Text,
    JsonKey,
    /// The value cannot be parsed the same way by every consumer.
    Ambiguous,
}

/// One addressable piece of an argument.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgumentSpan {
    /// JSON pointer to the leaf inside the argument value ("" for the root).
    pub pointer: String,
    pub role: SpanRole,
    /// Canonical text of the piece.
    pub text: String,
    /// Whoever controls a critical span controls where the action lands.
    pub critical: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubSpan {
    pub span: ArgumentSpan,
    pub label: TaintLabel,
    /// Untrusted content influenced this piece.
    pub tainted: bool,
    pub evidence: BTreeSet<EvidenceKind>,
    /// Untrusted spans the piece traces to.
    pub source_span_ids: BTreeSet<SpanId>,
    /// Trusted spans that contain exactly this piece. Coverage does not raise
    /// the label of a tainted piece; only a policy rule may act on it.
    pub trusted_span_ids: BTreeSet<SpanId>,
    /// Heuristic support from 0 to 100. Not a probability.
    pub confidence: u8,
}

/// Provenance of one argument.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub contract_version: ContractVersion,
    pub label: TaintLabel,
    pub tainted: bool,
    pub sub_spans: Vec<SubSpan>,
}

impl Provenance {
    /// The argument's label is the join of its parts. With no parts nothing is
    /// known about it.
    pub fn from_sub_spans(sub_spans: Vec<SubSpan>) -> Self {
        Self {
            contract_version: ContractVersion::CURRENT,
            label: sub_spans
                .iter()
                .map(|s| s.label)
                .reduce(TaintLabel::join)
                .unwrap_or(TaintLabel::Unknown),
            tainted: sub_spans.iter().any(|s| s.tainted),
            sub_spans,
        }
    }
}

/// Everything the taint analysis knows about one action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceReport {
    pub arguments: BTreeMap<String, Provenance>,
    /// The session has read untrusted content.
    pub session_untrusted_seen: bool,
}
