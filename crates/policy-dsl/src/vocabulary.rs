//! The words of the language and what they mean. The facts are those of
//! [`agent_os_contracts::POLICY_SCHEMA`].

use agent_os_contracts::{OperationKind, RiskTier, SpanRole};

pub const FACTS: &[(&str, &str)] = &[
    ("taint_available", "Every argument was analysed."),
    ("denylisted", "The tool, method or GraphQL field is on the denylist."),
    ("blocked_destination", "A destination is on the list of blocked ones."),
    ("internal_destination", "A private or loopback address that is not trusted."),
    ("approval_validated", "A person approved exactly this action."),
    ("critical_tainted", "Untrusted input supplied a part that decides where the action lands."),
    ("critical_unverified", "A part that decides where the action lands is not trusted."),
    ("influenced", "Untrusted input supplied some part of the action."),
    ("authority_trusted", "The action has destinations, and all of them are trusted."),
    ("session_untrusted_seen", "The session has read untrusted content."),
    ("sandboxed", "A command that the gateway runs in the sandbox."),
    ("cfg_allow_trusted_authority", "On in the presets balanced and permissive."),
    ("cfg_confirm_high_influence", "On in the preset permissive."),
    ("cfg_confirm_medium_influence", "On in the presets balanced and permissive."),
    ("cfg_block_unknown", "On in the preset strict."),
];

pub const TIERS: [(&str, RiskTier); 3] =
    [("low", RiskTier::Low), ("medium", RiskTier::Medium), ("high", RiskTier::High)];

/// What is known about the parts of an action that have one role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum State {
    Present,
    Trusted,
    Tainted,
    Unverified,
}

pub const STATES: [(&str, State, &str); 4] = [
    ("present", State::Present, "The action has such a part."),
    (
        "trusted",
        State::Trusted,
        "The action has such parts, and the user, the allowlist or a trusted tool named all of them.",
    ),
    (
        "tainted",
        State::Tainted,
        "Untrusted input supplied such a part, and nothing trusted names it.",
    ),
    (
        "unverified",
        State::Unverified,
        "Such a part is not trusted: untrusted input supplied it, or its origin is unknown.",
    ),
];

pub const OPERATIONS: [(&str, OperationKind, &str); 7] = [
    ("mcp_tool", OperationKind::McpTool, "A call of an MCP tool."),
    ("http_request", OperationKind::HttpRequest, "An HTTP request or a tunnel."),
    ("shell_exec", OperationKind::ShellExec, "A command in the workspace."),
    ("file_open", OperationKind::FileOpen, "Reading a file of the workspace."),
    ("file_write", OperationKind::FileWrite, "Writing a file of the workspace."),
    ("ipc_send", OperationKind::IpcSend, "A message to another agent."),
    ("agent_spawn", OperationKind::AgentSpawn, "Starting another agent."),
];

/// Where data ends up, with the operations that can get it there. A tool can do
/// anything, and a command whatever the sandbox leaves it.
pub const SINKS: &[(&str, &str, &[OperationKind])] = {
    use OperationKind::*;
    &[
        ("network", "Leaves this machine.", &[McpTool, HttpRequest, ShellExec]),
        ("message", "Reaches a person or another agent.", &[McpTool, IpcSend]),
        ("file_write", "Changes a file.", &[McpTool, ShellExec, FileWrite]),
        ("process", "Runs a program or an agent.", &[McpTool, ShellExec, AgentSpawn]),
        ("credential_read", "Reads what may be a secret.", &[McpTool, ShellExec, FileOpen]),
    ]
};

pub const SUBJECTS: [(&str, &str); 4] = [
    ("tier", "The risk of the action: low, medium or high."),
    ("operation", "The kind of action, such as http_request."),
    ("agent", "The name of the agent, in quotes."),
    ("target", "The tool, method, command folder, file or agent, in quotes."),
];

/// Subjects that look for a text in a list: the subject, the fact with the
/// list, and what it means.
pub const LISTS: [(&str, &str, &str); 3] = [
    ("path", "paths", "A file or folder that the action names, or a folder above it, in quotes."),
    ("program", "programs", "A program that a command runs, as the command names it, in quotes."),
    ("destination_port", "ports", "The port the action connects to, in quotes."),
];

pub const ROLES: [(&str, SpanRole, &str); 22] = [
    ("scheme", SpanRole::Scheme, "The scheme of a URL."),
    ("userinfo", SpanRole::Userinfo, "User name and password in a URL."),
    ("registrable_domain", SpanRole::RegistrableDomain, "The domain somebody owns, or an address."),
    ("subdomain", SpanRole::Subdomain, "What comes before the registrable domain."),
    ("port", SpanRole::Port, "The port of a URL."),
    ("path_segment", SpanRole::PathSegment, "One step of a path."),
    ("query_key", SpanRole::QueryKey, "A name in the query of a URL."),
    ("query_value", SpanRole::QueryValue, "A value in the query of a URL."),
    ("fragment", SpanRole::Fragment, "What follows # in a URL."),
    ("executable", SpanRole::Executable, "A program that a command runs."),
    ("env_assignment", SpanRole::EnvAssignment, "A variable set for a command."),
    ("flag", SpanRole::Flag, "An option of a command."),
    ("operand", SpanRole::Operand, "Any other word of a command."),
    ("redirect_file", SpanRole::RedirectFile, "A file that a command redirects to or from."),
    ("substitution", SpanRole::Substitution, "Something a command puts in or runs inside itself."),
    ("path_root", SpanRole::PathRoot, "The beginning of a file path."),
    ("path_traversal", SpanRole::PathTraversal, "A path that climbs with `..`."),
    ("recipient", SpanRole::Recipient, "Who a message goes to."),
    ("opaque", SpanRole::Opaque, "An account, a key or another value without structure."),
    ("text", SpanRole::Text, "Plain text."),
    ("json_key", SpanRole::JsonKey, "A name in structured content."),
    ("ambiguous", SpanRole::Ambiguous, "Something programs read in different ways."),
];

/// Every word with its meaning.
pub fn all() -> impl Iterator<Item = (&'static str, &'static str)> {
    let pairs = FACTS.iter().chain(&SUBJECTS).map(|(name, about)| (*name, *about));
    pairs
        .chain(LISTS.iter().map(|(name, _, about)| (*name, *about)))
        .chain(STATES.iter().map(|(name, _, about)| (*name, *about)))
        .chain(OPERATIONS.iter().map(|(name, _, about)| (*name, *about)))
        .chain(ROLES.iter().map(|(name, _, about)| (*name, *about)))
        .chain(SINKS.iter().map(|(name, about, _)| (*name, *about)))
        .chain(WORDS)
}

pub fn explain(word: &str) -> Option<&'static str> {
    all().find(|(name, _)| *name == word).map(|(_, about)| about)
}

pub const WORDS: [(&str, &str); 11] = [
    ("block", "Matching actions never happen, not even with an approval."),
    (
        "guard",
        "Matching actions do not go ahead, but a confirm rule can hold them for a person. \
         Add `not approval_validated`, so that an approval lifts it.",
    ),
    ("allow", "Matching actions go ahead, unless a block or a guard matches as well."),
    ("confirm", "Matching actions wait for a person, unless they are allowed or blocked."),
    ("permit", "Allows and confirms at once."),
    ("let", "Names a condition for the rules below."),
    ("when", "The condition under which the rule matches. Without one, it always does."),
    ("accepts", "`accepts tainted SINK`: says that untrusted input may reach the sink this way."),
    ("reaches", "The kind of action can bring data to this sink."),
    ("every", "`every destination in [...]`: there are destinations, and all are in the list."),
    ("some", "`some destination in [...]`: at least one destination is in the list."),
];
