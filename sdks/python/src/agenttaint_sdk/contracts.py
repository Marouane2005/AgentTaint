"""The version 1 contracts as dataclasses.

``from_json`` accepts what the Rust types accept and ``to_json`` writes what
they write. A message with another major version is refused, both when it is
read and when it is built.
"""

from __future__ import annotations

import dataclasses
import functools
import re
import types
import typing
from dataclasses import dataclass, field
from enum import Enum
from typing import Annotated, Any, ClassVar, TypeVar, Union

CONTRACT_VERSION = "1.11"

# Unsigned numbers as wide as in the Rust types.
U8 = Annotated[int, 2**8]
U32 = Annotated[int, 2**32]
U64 = Annotated[int, 2**64]

T = TypeVar("T", bound="Contract")


class ContractError(ValueError):
    """A message is malformed or of a version this package does not know."""


def check_version(version: object) -> str:
    """Returns ``version`` if its major version is known."""
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]{1,5}\.[0-9]{1,5}", version):
        raise ContractError(f"malformed contract version {version!r}")
    major, minor = (int(part) for part in version.split("."))
    if max(major, minor) > 0xFFFF:
        raise ContractError(f"malformed contract version {version!r}")
    if major != int(CONTRACT_VERSION.split(".")[0]):
        raise ContractError(
            f"unsupported contract major version {major} (this package speaks {CONTRACT_VERSION})"
        )
    return f"{major}.{minor}"


@functools.cache
def _hints(cls: Any) -> dict[str, Any]:
    return typing.get_type_hints(cls, include_extras=True)


def _read(hint: Any, value: Any, where: str) -> Any:
    """Checks ``value`` against a type and converts it."""

    def expect(condition: bool, what: str) -> None:
        if not condition:
            raise ContractError(f"{where} is not {what}")

    if hint is Any:
        return value
    origin = typing.get_origin(hint)
    arguments = typing.get_args(hint)
    if origin is Annotated:
        limit = arguments[1]
        expect(type(value) is int and 0 <= value < limit, f"a whole number below {limit}")
        return value
    if origin in (Union, types.UnionType):
        inner = next(a for a in arguments if a is not type(None))
        return None if value is None else _read(inner, value, where)
    if origin is tuple:
        expect(isinstance(value, (list, tuple)), "a list")
        if arguments[1:] == (...,):
            return tuple(_read(arguments[0], v, f"{where}[{i}]") for i, v in enumerate(value))
        expect(len(value) == len(arguments), f"a list of {len(arguments)}")
        return tuple(_read(a, v, where) for a, v in zip(arguments, value, strict=True))
    if origin is frozenset:
        expect(isinstance(value, list), "a list")
        return frozenset(_read(arguments[0], v, f"{where}[{i}]") for i, v in enumerate(value))
    if origin is dict:
        expect(isinstance(value, dict), "an object")
        return {str(k): _read(arguments[1], v, f"{where}.{k}") for k, v in value.items()}
    if issubclass(hint, Contract):
        return hint.from_json(value)
    if issubclass(hint, Enum):
        try:
            return hint(value)
        except ValueError:
            raise ContractError(f"{where}: unknown {hint.__name__} {value!r}") from None
    expect(type(value) is hint, f"of type {hint.__name__}")
    return value


def _write(value: Any) -> Any:
    if isinstance(value, Contract):
        return value.to_json()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, frozenset):
        # The order Rust gives a set: enums as declared, text by its bytes.
        order = list(EvidenceKind)
        value = sorted(value, key=lambda v: order.index(v) if isinstance(v, EvidenceKind) else v)
    if isinstance(value, (list, tuple)):
        return [_write(item) for item in value]
    if isinstance(value, dict):
        return {key: _write(item) for key, item in value.items()}
    return value


class Contract:
    """Base of all contract types."""

    #: Unknown fields are an error instead of being ignored.
    _closed: ClassVar[bool] = False

    def __post_init__(self) -> None:
        version = getattr(self, "contract_version", None)
        if version is not None:
            object.__setattr__(self, "contract_version", check_version(version))

    @classmethod
    def from_json(cls: type[T], value: Any) -> T:
        """Reads a decoded JSON object."""
        if not isinstance(value, dict):
            raise ContractError(f"{cls.__name__} is not an object")
        fields = {f.name: f for f in dataclasses.fields(cls)}  # type: ignore[arg-type]
        unknown = value.keys() - fields.keys()
        if cls._closed and unknown:
            raise ContractError(f"{cls.__name__} has unknown fields: {', '.join(sorted(unknown))}")
        hints = _hints(cls)  # type: ignore[arg-type]
        found = {}
        for name, about in fields.items():
            if name in value:
                found[name] = _read(hints[name], value[name], f"{cls.__name__}.{name}")
            elif type(None) in typing.get_args(hints[name]):
                found[name] = None
            elif not about.metadata.get("optional"):
                raise ContractError(f"{cls.__name__}.{name} is missing")
        return cls(**found)

    def to_json(self) -> Any:
        """The object as ``json.dumps`` takes it."""
        return {
            f.name: _write(getattr(self, f.name))
            for f in dataclasses.fields(self)  # type: ignore[arg-type]
            if getattr(self, f.name) not in (None, ()) or not f.metadata.get("left_out_if_empty")
        }


def _optional(factory: Any) -> Any:
    """A field that may be absent in a message."""
    return field(default_factory=factory, metadata={"optional": True})


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    CONFIRM = "CONFIRM"
    BLOCK = "BLOCK"


class TaintLabel(str, Enum):
    KNOWN = "KNOWN"
    INFERRED = "INFERRED"
    UNKNOWN = "UNKNOWN"


class RiskTier(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class OperationKind(str, Enum):
    MCP_TOOL = "mcp_tool"
    HTTP_REQUEST = "http_request"
    SHELL_EXEC = "shell_exec"
    FILE_OPEN = "file_open"
    FILE_WRITE = "file_write"
    IPC_SEND = "ipc_send"
    AGENT_SPAWN = "agent_spawn"


class ArgumentKind(str, Enum):
    URL = "url"
    HOST = "host"
    PATH = "path"
    COMMAND = "command"
    RECIPIENT = "recipient"
    OPAQUE = "opaque"
    CONTENT = "content"


class Trust(str, Enum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class SourceKind(str, Enum):
    USER_INSTRUCTION = "user_instruction"
    TRUSTED_CONFIG = "trusted_config"
    TOOL_RESULT = "tool_result"
    TOOL_METADATA = "tool_metadata"
    RETRIEVED_DOCUMENT = "retrieved_document"
    EMAIL = "email"
    WEB_PAGE = "web_page"
    FILE = "file"
    AGENT_MESSAGE = "agent_message"
    ENVIRONMENT = "environment"


class EvidenceKind(str, Enum):
    DECLARED = "declared"
    OBSERVED = "observed"
    TRUSTED_SCOPE = "trusted_scope"
    LEXICAL = "lexical"
    STRUCTURAL = "structural"
    ENCODED = "encoded"
    SEMANTIC = "semantic"


class SpanRole(str, Enum):
    SCHEME = "scheme"
    USERINFO = "userinfo"
    REGISTRABLE_DOMAIN = "registrable_domain"
    SUBDOMAIN = "subdomain"
    PORT = "port"
    PATH_SEGMENT = "path_segment"
    QUERY_KEY = "query_key"
    QUERY_VALUE = "query_value"
    FRAGMENT = "fragment"
    EXECUTABLE = "executable"
    ENV_ASSIGNMENT = "env_assignment"
    FLAG = "flag"
    OPERAND = "operand"
    REDIRECT_FILE = "redirect_file"
    SUBSTITUTION = "substitution"
    PATH_ROOT = "path_root"
    PATH_TRAVERSAL = "path_traversal"
    RECIPIENT = "recipient"
    OPAQUE = "opaque"
    TEXT = "text"
    JSON_KEY = "json_key"
    AMBIGUOUS = "ambiguous"


class EventKind(str, Enum):
    DECISION = "decision"
    INPUT_OBSERVED = "input_observed"
    APPROVAL_CONSUMED = "approval_consumed"
    APPROVAL_GRANTED = "approval_granted"
    APPROVAL_DENIED = "approval_denied"
    CAPABILITY_REVOKED = "capability_revoked"
    CAPABILITY_PRESENTED = "capability_presented"
    AGENT_SPAWNED = "agent_spawned"
    SANDBOX_RAN = "sandbox_ran"
    SESSION_STOPPED = "session_stopped"
    ROLE_CHANGED = "role_changed"
    CONTROL_ACTION = "control_action"
    POLICY_ACTIVATED = "policy_activated"
    CALL_JOURNALED = "call_journaled"
    BUDGET_CHARGED = "budget_charged"
    LOG_RECOVERED = "log_recovered"


class BudgetKind(str, Enum):
    TOKENS = "tokens"
    COST_MICROS = "cost_micros"
    NETWORK_BYTES = "network_bytes"


class SealKind(str, Enum):
    HEAD = "head"
    CHECKPOINT = "checkpoint"


@dataclass(frozen=True)
class TypedArgument(Contract):
    kind: ArgumentKind
    value: Any


@dataclass(frozen=True)
class ActionRequest(Contract):
    """The canonical form of every mediated action."""

    agent_id: str
    session_id: str
    operation: OperationKind
    target: str
    arguments: dict[str, TypedArgument]
    contract_version: str = CONTRACT_VERSION
    declared_lineage: dict[str, tuple[str, ...]] = _optional(dict)
    observed_inputs: tuple[str, ...] = _optional(tuple)


@dataclass(frozen=True)
class ObservedInput(Contract):
    """Content that reached the agent and may influence later actions."""

    session_id: str
    source: SourceKind
    trust: Trust
    origin: str
    content: str
    contract_version: str = CONTRACT_VERSION


@dataclass(frozen=True)
class AgentMessage(Contract):
    """What another agent sent. The text is untrusted either way; ``tainted``
    says that untrusted content is known to have influenced it."""

    _closed = True

    session_id: str
    sender: str
    recipient: str
    text: str
    span_id: str
    label: TaintLabel
    tainted: bool
    source_span_ids: frozenset[str]
    contract_version: str = CONTRACT_VERSION


@dataclass(frozen=True)
class ArgumentSpan(Contract):
    """One piece of an argument, such as the domain of a URL."""

    pointer: str
    role: SpanRole
    text: str
    critical: bool


@dataclass(frozen=True)
class SubSpan(Contract):
    """Where one piece of an argument came from."""

    span: ArgumentSpan
    label: TaintLabel
    tainted: bool
    evidence: frozenset[EvidenceKind]
    source_span_ids: frozenset[str]
    trusted_span_ids: frozenset[str]
    confidence: U8


@dataclass(frozen=True)
class Provenance(Contract):
    label: TaintLabel
    tainted: bool
    sub_spans: tuple[SubSpan, ...]
    contract_version: str = CONTRACT_VERSION


@dataclass(frozen=True)
class ProvenanceReport(Contract):
    arguments: dict[str, Provenance]
    session_untrusted_seen: bool


@dataclass(frozen=True)
class PolicyInput(Contract):
    """Everything a decision may depend on."""

    request: ActionRequest
    risk: RiskTier
    provenance: ProvenanceReport | None
    approval_validated: bool
    nonce: U64
    contract_version: str = CONTRACT_VERSION


@dataclass(frozen=True)
class Evidence(Contract):
    """Why one piece of an argument contributed to a decision."""

    argument: str
    pointer: str
    role: SpanRole
    excerpt: str
    critical: bool
    label: TaintLabel
    tainted: bool
    kinds: frozenset[EvidenceKind]
    source_span_ids: frozenset[str]
    trusted_span_ids: frozenset[str]


@dataclass(frozen=True)
class PolicyDecision(Contract):
    decision_id: str
    verdict: Verdict
    reason_code: str
    matched_rules: tuple[str, ...]
    labels: dict[str, TaintLabel]
    evidence: tuple[Evidence, ...]
    action_digest: str
    input_digest: str
    policy_digest: str
    contract_version: str = CONTRACT_VERSION


@dataclass(frozen=True)
class ApprovalClaims(Contract):
    """What a person approved or denied: one held decision, for one action."""

    _closed = True

    decision_id: str
    action_digest: str
    session_id: str
    approver: str
    expires_at_ms: U64
    contract_version: str = CONTRACT_VERSION


@dataclass(frozen=True)
class AuditEvent(Contract):
    """Envelope of one audit record."""

    _closed = True

    sequence: U64
    session_id: str
    kind: EventKind
    payload_hash: str
    previous_hash: str
    timestamp_ms: U64
    decision_id: str | None = None
    contract_version: str = CONTRACT_VERSION


@dataclass(frozen=True)
class Usage(Contract):
    """An amount of everything that is counted against budgets."""

    tokens: U64
    #: Millionths of the currency of the operator's price table.
    cost_micros: U64
    network_bytes: U64


@dataclass(frozen=True)
class BudgetShortage(Contract):
    """A budget that is used up, or too small for an action."""

    capability: str
    budget: BudgetKind
    limit: U64
    used: U64
    wanted: U64


@dataclass(frozen=True)
class DecisionRecord(Contract):
    """Payload of a decision event."""

    decision: PolicyDecision
    action: ActionRequest
    approval: ApprovalClaims | None = None
    #: Ids of the capabilities it was made under, the operator's first.
    capabilities: tuple[str, ...] = field(
        default=(), metadata={"optional": True, "left_out_if_empty": True}
    )
    #: How long the gateway took, in microseconds.
    decided_in_us: U64 | None = field(default=None, metadata={"left_out_if_empty": True})
    #: What was set aside for it before it was released.
    reserved: Usage | None = field(default=None, metadata={"left_out_if_empty": True})
    #: Why it was held with the reason ``budget-exhausted``.
    shortages: tuple[BudgetShortage, ...] = field(
        default=(), metadata={"optional": True, "left_out_if_empty": True}
    )


@dataclass(frozen=True)
class Seal(Contract):
    """A signed statement about the first ``size`` events of a log."""

    _closed = True

    kind: SealKind
    size: U64
    head_hash: str
    merkle_root: str
    timestamp_ms: U64
    contract_version: str = CONTRACT_VERSION


@dataclass(frozen=True)
class CapabilityBudget(Contract):
    """No limit of a kind if it is None."""

    _closed = True

    max_calls: U64
    max_children: U32
    max_tokens: U64 | None = field(default=None, metadata={"left_out_if_empty": True})
    #: Millionths of the currency of the operator's price table.
    max_cost_micros: U64 | None = field(default=None, metadata={"left_out_if_empty": True})
    max_network_bytes: U64 | None = field(default=None, metadata={"left_out_if_empty": True})


@dataclass(frozen=True)
class CapabilityClaims(Contract):
    _closed = True

    issuer: str
    subject_agent: str
    session_id: str
    operations: tuple[OperationKind, ...]
    resources: frozenset[str]
    budget: CapabilityBudget
    expires_at_ms: U64
    revocation_id: str
    parents: tuple[str, ...]
    contract_version: str = CONTRACT_VERSION


@dataclass(frozen=True)
class ResourceLimits(Contract):
    _closed = True

    memory_bytes: U64
    max_processes: U32
    #: 1000 is one processor. The process sandbox needs a multiple of that.
    cpu_millis_per_second: U32
    wall_clock_ms: U64


@dataclass(frozen=True)
class NetworkPolicy(Contract):
    """No network at all, or only the mediating proxy at an address."""

    proxy_address: str | None = None

    @classmethod
    def from_json(cls, value: Any) -> NetworkPolicy:
        if value == "deny_all":
            return cls()
        inner = value.get("proxy_only") if isinstance(value, dict) and len(value) == 1 else None
        closed = isinstance(inner, dict) and inner.keys() == {"address"}
        if not closed or not isinstance(inner["address"], str):
            raise ContractError(f"unknown network policy {value!r}")
        return cls(inner["address"])

    def to_json(self) -> Any:
        if self.proxy_address is None:
            return "deny_all"
        return {"proxy_only": {"address": self.proxy_address}}


@dataclass(frozen=True)
class SandboxSpec(Contract):
    """What a sandboxed program may reach. Every grant is explicit."""

    _closed = True

    agent_id: str
    session_id: str
    command: tuple[str, ...]
    working_dir: str
    limits: ResourceLimits
    environment: tuple[tuple[str, str], ...] = _optional(tuple)
    read_only_paths: tuple[str, ...] = _optional(tuple)
    writable_paths: tuple[str, ...] = _optional(tuple)
    network: NetworkPolicy = _optional(NetworkPolicy)
    contract_version: str = CONTRACT_VERSION
