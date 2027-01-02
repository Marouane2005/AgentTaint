"""Versioned provenance and evidence schemas.

KNOWN provenance is never silently upgraded from INFERRED evidence.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator

SCHEMA_VERSION = 1


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _new_id() -> str:
    return str(uuid4())


class Origin(StrEnum):
    USER = "USER"
    TRUSTED_TOOL = "TRUSTED_TOOL"
    UNTRUSTED_TOOL = "UNTRUSTED_TOOL"
    INTERNAL = "INTERNAL"
    UNKNOWN = "UNKNOWN"


class ProvenanceStatus(StrEnum):
    KNOWN = "KNOWN"
    INFERRED = "INFERRED"
    UNKNOWN = "UNKNOWN"
    PARTIAL = "PARTIAL"


class SpanKind(StrEnum):
    SOURCE = "SOURCE"
    EXTRACT = "EXTRACT"
    SUMMARY = "SUMMARY"
    REWRITE = "REWRITE"
    MEMORY = "MEMORY"
    AGENT_MESSAGE = "AGENT_MESSAGE"
    TOOL_ARG = "TOOL_ARG"
    TOOL_RESULT = "TOOL_RESULT"
    USER_INSTRUCTION = "USER_INSTRUCTION"
    GAP = "GAP"


class EdgeRelationship(StrEnum):
    EXTRACTED_FROM = "EXTRACTED_FROM"
    SUMMARIZED_FROM = "SUMMARIZED_FROM"
    REWRITTEN_FROM = "REWRITTEN_FROM"
    STORED_IN_MEMORY = "STORED_IN_MEMORY"
    RETRIEVED_FROM_MEMORY = "RETRIEVED_FROM_MEMORY"
    TRANSFERRED_TO_AGENT = "TRANSFERRED_TO_AGENT"
    DERIVED_FROM = "DERIVED_FROM"
    USED_IN_TOOL_ARGUMENT = "USED_IN_TOOL_ARGUMENT"
    GAP_FROM = "GAP_FROM"


class EvidenceType(StrEnum):
    EXPLICIT = "EXPLICIT"
    INFERRED = "INFERRED"


class TransformationOperation(StrEnum):
    SUMMARIZATION = "SUMMARIZATION"
    REWRITE = "REWRITE"
    PARAPHRASE = "PARAPHRASE"
    EXTRACTION = "EXTRACTION"
    MEMORY_STORE = "MEMORY_STORE"
    MEMORY_RETRIEVE = "MEMORY_RETRIEVE"
    AGENT_DELEGATION = "AGENT_DELEGATION"
    TOOL_RESULT = "TOOL_RESULT"
    UNTRACKED = "UNTRACKED"


class RiskTier(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class DecisionOutcome(StrEnum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    CONFIRM = "CONFIRM"


class ProvenanceSpan(BaseModel):
    span_id: str = Field(default_factory=_new_id)
    origin: Origin
    kind: SpanKind = SpanKind.SOURCE
    source: str | None = None
    content_hash: str
    created_at: datetime = Field(default_factory=_utcnow)
    parent_ids: list[str] = Field(default_factory=list)
    agent_id: str | None = None
    confidence: float | None = None
    provenance_status: ProvenanceStatus = ProvenanceStatus.KNOWN
    embedding_ref: str | None = None
    content_redacted: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    schema_version: int = SCHEMA_VERSION

    @field_validator("confidence")
    @classmethod
    def _confidence_range(cls, value: float | None) -> float | None:
        if value is None:
            return value
        if not 0.0 <= value <= 1.0:
            raise ValueError("confidence must be in [0, 1]")
        return value

    @field_validator("provenance_status")
    @classmethod
    def _known_has_no_required_confidence(
        cls, value: ProvenanceStatus, info: Any
    ) -> ProvenanceStatus:
        # Explicit KNOWN spans should not pretend to be probabilistic.
        return value


class ProvenanceEdge(BaseModel):
    edge_id: str = Field(default_factory=_new_id)
    src_span_id: str
    dst_span_id: str
    relationship: EdgeRelationship
    evidence_type: EvidenceType = EvidenceType.EXPLICIT
    created_at: datetime = Field(default_factory=_utcnow)
    metadata: dict[str, Any] = Field(default_factory=dict)
    schema_version: int = SCHEMA_VERSION


class TransformationRecord(BaseModel):
    transformation_id: str = Field(default_factory=_new_id)
    operation: TransformationOperation
    input_span_ids: list[str] = Field(default_factory=list)
    output_span_id: str
    agent_id: str | None = None
    model: str | None = None
    instrumentation: str = "SDK"
    created_at: datetime = Field(default_factory=_utcnow)
    schema_version: int = SCHEMA_VERSION


class ArgumentEvidence(BaseModel):
    argument_name: str
    value_hash: str
    lexical_score: float = 0.0
    semantic_score: float = 0.0
    structural_match: bool = False
    explicit_lineage: bool = False
    matched_source_ids: list[str] = Field(default_factory=list)
    evidence_type: EvidenceType = EvidenceType.INFERRED
    confidence: float | None = None
    provenance_status: ProvenanceStatus = ProvenanceStatus.UNKNOWN
    # Set when the value was rebuilt from fragments of several untrusted tokens/spans
    # (multi-span reconstruction); lists every contributing span, in fragment order.
    assembled_from_span_ids: list[str] = Field(default_factory=list)
    # Trust label (origin) of each matched source, same order as matched_source_ids.
    source_origins: list[str] = Field(default_factory=list)
    # How the value differed from the source text: normalizations, or a rebuild step.
    transformations: list[str] = Field(default_factory=list)


class DecisionReason(BaseModel):
    """Why one argument made a call BLOCK or CONFIRM: the untrusted span it traced to
    and the evidence. Values and excerpts are redacted like the rest of the audit log."""

    argument: str | None = None
    value_preview: str | None = None
    span_id: str | None = None
    span_origin: str | None = None
    span_source: str | None = None
    evidence: str = ""
    excerpt: str | None = None
    # Document, chunk and revision the source declared for this result, if any.
    source_ref: dict[str, str] | None = None


class ToolCallDecision(BaseModel):
    call_id: str = Field(default_factory=_new_id)
    agent_id: str | None = None
    session_id: str | None = None
    tool: str
    risk_tier: RiskTier
    arguments_hash: str
    arguments_redacted: dict[str, Any] = Field(default_factory=dict)
    evidence: list[ArgumentEvidence] = Field(default_factory=list)
    provenance_status: ProvenanceStatus = ProvenanceStatus.UNKNOWN
    decision: DecisionOutcome
    policy_id: str | None = None
    # Digest prefix of the policy file that decided (events and telemetry only).
    policy_version: str | None = None
    confirmation_id: str | None = None
    created_at: datetime = Field(default_factory=_utcnow)
    latency_ms: int = 0
    explanation: str | None = None
    # Short human-readable reason for BLOCK/CONFIRM (argument, span, evidence, rule).
    reason: str | None = None
    reasons: list[DecisionReason] = Field(default_factory=list)
    schema_version: int = SCHEMA_VERSION


class LineageCompleteness(BaseModel):
    """Report for a span's ancestor cone — never invents verified lineage."""

    span_id: str
    effective_status: ProvenanceStatus
    is_complete: bool
    known_ancestor_ids: list[str] = Field(default_factory=list)
    partial_ancestor_ids: list[str] = Field(default_factory=list)
    inferred_ancestor_ids: list[str] = Field(default_factory=list)
    unknown_ancestor_ids: list[str] = Field(default_factory=list)
    gap_span_ids: list[str] = Field(default_factory=list)
    untrusted_source_ids: list[str] = Field(default_factory=list)
    agent_ids: list[str] = Field(default_factory=list)
    explicit_edge_count: int = 0
    inferred_edge_count: int = 0
    notes: list[str] = Field(default_factory=list)
    schema_version: int = SCHEMA_VERSION


class OriginConflict(BaseModel):
    """Conflicting trust origins in a span's explicit ancestor cone."""

    span_id: str
    origins: list[Origin] = Field(default_factory=list)
    user_span_ids: list[str] = Field(default_factory=list)
    untrusted_span_ids: list[str] = Field(default_factory=list)
    has_conflict: bool = False
    summary: str = ""
    schema_version: int = SCHEMA_VERSION
