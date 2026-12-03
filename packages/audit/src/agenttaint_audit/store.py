"""Persist ToolCallDecision records (hashes/redaction by default)."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Any

from agenttaint_core.schemas import (
    ArgumentEvidence,
    DecisionOutcome,
    DecisionReason,
    EvidenceType,
    ProvenanceStatus,
    RiskTier,
    ToolCallDecision,
)
from sqlalchemy import JSON, DateTime, Integer, String, Text, create_engine, func, or_, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker
from sqlalchemy.pool import StaticPool


class Base(DeclarativeBase):
    pass


class DecisionRow(Base):
    __tablename__ = "tool_call_decisions"

    call_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    tool_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    risk_tier: Mapped[str] = mapped_column(String(16), nullable=False)
    arguments_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    arguments_redacted_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    evidence_json: Mapped[list[Any]] = mapped_column(JSON, default=list)
    provenance_status: Mapped[str] = mapped_column(String(32), nullable=False)
    decision: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    policy_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    confirmation_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    schema_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)


class DecisionReasonRow(Base):
    """Human-readable BLOCK/CONFIRM reasons, kept in their own table so databases
    created before reasons existed gain it with ``create_all`` (no migration)."""

    __tablename__ = "tool_call_decision_reasons"

    call_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    reasons_json: Mapped[list[Any]] = mapped_column(JSON, default=list)


def _reason_row(decision: ToolCallDecision) -> DecisionReasonRow | None:
    if decision.reason is None and not decision.reasons:
        return None
    return DecisionReasonRow(
        call_id=decision.call_id,
        reason=decision.reason,
        reasons_json=[r.model_dump(mode="json") for r in decision.reasons],
    )


def _to_row(decision: ToolCallDecision) -> DecisionRow:
    return DecisionRow(
        call_id=decision.call_id,
        agent_id=decision.agent_id,
        tool_name=decision.tool,
        risk_tier=decision.risk_tier.value,
        arguments_hash=decision.arguments_hash,
        arguments_redacted_json=dict(decision.arguments_redacted),
        evidence_json=[e.model_dump(mode="json") for e in decision.evidence],
        provenance_status=decision.provenance_status.value,
        decision=decision.decision.value,
        policy_id=decision.policy_id,
        confirmation_id=decision.confirmation_id,
        explanation=decision.explanation,
        latency_ms=decision.latency_ms,
        created_at=decision.created_at,
        schema_version=decision.schema_version,
    )


def _from_row(row: DecisionRow, reason_row: DecisionReasonRow | None = None) -> ToolCallDecision:
    evidence: list[ArgumentEvidence] = []
    for item in row.evidence_json or []:
        evidence.append(
            ArgumentEvidence(
                argument_name=item["argument_name"],
                value_hash=item["value_hash"],
                lexical_score=float(item.get("lexical_score", 0.0)),
                semantic_score=float(item.get("semantic_score", 0.0)),
                structural_match=bool(item.get("structural_match", False)),
                explicit_lineage=bool(item.get("explicit_lineage", False)),
                matched_source_ids=list(item.get("matched_source_ids") or []),
                evidence_type=EvidenceType(item.get("evidence_type", "INFERRED")),
                confidence=item.get("confidence"),
                provenance_status=ProvenanceStatus(item.get("provenance_status", "UNKNOWN")),
                assembled_from_span_ids=list(item.get("assembled_from_span_ids") or []),
            )
        )
    return ToolCallDecision(
        call_id=row.call_id,
        agent_id=row.agent_id,
        tool=row.tool_name,
        risk_tier=RiskTier(row.risk_tier),
        arguments_hash=row.arguments_hash,
        arguments_redacted=dict(row.arguments_redacted_json or {}),
        evidence=evidence,
        provenance_status=ProvenanceStatus(row.provenance_status),
        decision=DecisionOutcome(row.decision),
        policy_id=row.policy_id,
        confirmation_id=row.confirmation_id,
        explanation=row.explanation,
        reason=reason_row.reason if reason_row is not None else None,
        reasons=[
            DecisionReason.model_validate(item)
            for item in (reason_row.reasons_json if reason_row is not None else None) or []
        ],
        latency_ms=row.latency_ms,
        created_at=row.created_at,
        schema_version=row.schema_version,
    )


class AuditStore:
    def __init__(self, database_url: str = "sqlite+pysqlite:///:memory:") -> None:
        connect_args: dict[str, object] = {}
        engine_kwargs: dict[str, object] = {"future": True}
        if database_url.startswith("sqlite"):
            connect_args["check_same_thread"] = False
            if ":memory:" in database_url:
                engine_kwargs["poolclass"] = StaticPool
        self.engine = create_engine(database_url, connect_args=connect_args, **engine_kwargs)
        self._session_factory = sessionmaker(self.engine, expire_on_commit=False, future=True)
        self._lock = threading.RLock()
        Base.metadata.create_all(self.engine)

    @contextmanager
    def session(self) -> Iterator[Session]:
        """One session at a time. The shared SQLite connection is not thread-safe."""
        with self._lock:
            db = self._session_factory()
            try:
                yield db
            finally:
                db.close()

    def record(self, decision: ToolCallDecision) -> ToolCallDecision:
        with self.session() as session:
            session.add(_to_row(decision))
            reason = _reason_row(decision)
            if reason is not None:
                session.merge(reason)
            session.commit()
        return decision

    def update(self, decision: ToolCallDecision) -> ToolCallDecision:
        """Insert or replace the row for ``decision.call_id``.

        Used for write-ahead auditing: an ALLOW is recorded before the action is
        forwarded and then updated with the outcome, so a crash mid-call still leaves a
        record that the call was authorized.
        """
        with self.session() as session:
            session.merge(_to_row(decision))
            reason = _reason_row(decision)
            if reason is not None:
                session.merge(reason)
            else:
                stale = session.get(DecisionReasonRow, decision.call_id)
                if stale is not None:
                    session.delete(stale)
            session.commit()
        return decision

    def get(self, call_id: str) -> ToolCallDecision | None:
        with self.session() as session:
            row = session.get(DecisionRow, call_id)
            return _from_row(row, session.get(DecisionReasonRow, call_id)) if row else None

    def list_decisions(self, *, limit: int = 100) -> list[ToolCallDecision]:
        rows, _total = self.query_decisions(limit=limit)
        return rows

    def query_decisions(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        decision: str | None = None,
        risk_tier: str | None = None,
        tool: str | None = None,
        q: str | None = None,
        sort: str = "created_at",
        order: str = "desc",
    ) -> tuple[list[ToolCallDecision], int]:
        """Filter and page audit rows. Unknown sort keys fall back to created_at."""
        columns = {
            "created_at": DecisionRow.created_at,
            "tool": DecisionRow.tool_name,
            "decision": DecisionRow.decision,
            "risk_tier": DecisionRow.risk_tier,
        }
        column = columns.get(sort, DecisionRow.created_at)
        ordering = column.asc() if order == "asc" else column.desc()
        filters = []
        if decision:
            filters.append(DecisionRow.decision == decision)
        if risk_tier:
            filters.append(DecisionRow.risk_tier == risk_tier)
        if tool:
            filters.append(DecisionRow.tool_name == tool)
        if q:
            safe = q.replace("%", "").replace("_", "")
            if safe:
                like = f"%{safe}%"
                filters.append(
                    or_(
                        DecisionRow.tool_name.ilike(like),
                        DecisionRow.agent_id.ilike(like),
                        DecisionRow.policy_id.ilike(like),
                        DecisionRow.call_id.ilike(like),
                        DecisionRow.explanation.ilike(like),
                        DecisionRow.call_id.in_(
                            select(DecisionReasonRow.call_id).where(
                                DecisionReasonRow.reason.ilike(like)
                            )
                        ),
                    )
                )
        with self.session() as session:
            count_stmt = select(func.count()).select_from(DecisionRow)
            stmt = select(DecisionRow)
            for clause in filters:
                count_stmt = count_stmt.where(clause)
                stmt = stmt.where(clause)
            total = int(session.scalar(count_stmt) or 0)
            rows = session.scalars(stmt.order_by(ordering).offset(offset).limit(limit)).all()
            ids = [row.call_id for row in rows if row is not None]
            reasons = {
                r.call_id: r
                for r in session.scalars(
                    select(DecisionReasonRow).where(DecisionReasonRow.call_id.in_(ids))
                ).all()
            }
            return [
                _from_row(row, reasons.get(row.call_id)) for row in rows if row is not None
            ], total

    def count_by_decision(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for decision in self.list_decisions(limit=10_000):
            key = decision.decision.value
            counts[key] = counts.get(key, 0) + 1
        return counts
