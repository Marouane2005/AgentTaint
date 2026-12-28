"""Put the AgentTaint Gateway between an AI agent and its tools.

Every decision is made by the ``agenttaint-gateway`` program; this package
starts it, talks to it and enforces what it says.
"""

from .approval import Approver
from .contracts import (
    CONTRACT_VERSION,
    ActionRequest,
    AgentMessage,
    ApprovalClaims,
    AuditEvent,
    ContractError,
    DecisionRecord,
    Evidence,
    NetworkPolicy,
    ObservedInput,
    PolicyDecision,
    Provenance,
    ResourceLimits,
    SandboxSpec,
    SourceKind,
    SubSpan,
    Trust,
    TypedArgument,
    Verdict,
)
from .gateway import (
    Agent,
    Gateway,
    GatewayError,
    Listener,
    Permitted,
    Refused,
    Workspace,
    agents,
    egress_proxy,
    mcp_http,
    proxy_command,
    workspace,
)
from .middleware import GuardedSession, guard_tool
from .programs import ProgramNotFound, find_program
from .sandbox import SandboxUnavailable, check_sandbox, run_sandboxed, sandbox_command

__all__ = [
    "CONTRACT_VERSION",
    "ActionRequest",
    "Agent",
    "AgentMessage",
    "ApprovalClaims",
    "Approver",
    "AuditEvent",
    "ContractError",
    "DecisionRecord",
    "Evidence",
    "Gateway",
    "GatewayError",
    "GuardedSession",
    "Listener",
    "NetworkPolicy",
    "ObservedInput",
    "Permitted",
    "PolicyDecision",
    "ProgramNotFound",
    "Provenance",
    "Refused",
    "ResourceLimits",
    "SandboxSpec",
    "SandboxUnavailable",
    "SourceKind",
    "SubSpan",
    "Trust",
    "TypedArgument",
    "Verdict",
    "Workspace",
    "agents",
    "check_sandbox",
    "egress_proxy",
    "find_program",
    "guard_tool",
    "mcp_http",
    "proxy_command",
    "run_sandboxed",
    "sandbox_command",
    "workspace",
]
