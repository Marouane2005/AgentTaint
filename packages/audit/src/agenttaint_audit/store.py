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
from sqlalchemy import (
    JSON,
    DateTime,
    Integer,
    String,
    Text,
    and_,
    create_engine,
    func,
    or_,
    select,
)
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


class DecisionDetailRow(Base):
    """Per-decision details added after 1.0 (session id, human-readable reasons).

    Kept in their own table so audit databases created by 1.0 gain it with
    ``create_all`` and need no migration of ``tool_call_decisions``.
    """

    __tablename__ = "tool_call_decision_details"

    call_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    reasons_json: Mapped[list[Any]] = mapped_column(JSON, default=list)


def _detail_row(decision: ToolCallDecision) -> DecisionDetailRow | None:
    if decision.reason is None and not decision.reasons and decision.session_id is None:
        return None
    return DecisionDetailRow(
        call_id=decision.call_id,
        session_id=decision.session_id,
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


def _from_row(row: DecisionRow, detail: DecisionDetailRow | None = None) -> ToolCallDecision:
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
                source_origins=list(item.get("source_origins") or []),
                transformations=list(item.get("transformations") or []),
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
        session_id=detail.session_id if detail is not None else None,
        reason=detail.reason if detail is not None else None,
        reasons=[
            DecisionReason.model_validate(item)
            for item in (detail.reasons_json if detail is not None else None) or []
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
            reason = _detail_row(decision)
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
            reason = _detail_row(decision)
            if reason is not None:
                session.merge(reason)
            else:
                stale = session.get(DecisionDetailRow, decision.call_id)
                if stale is not None:
                    session.delete(stale)
            session.commit()
        return decision

    def get(self, call_id: str) -> ToolCallDecision | None:
        with self.session() as session:
            row = session.get(DecisionRow, call_id)
            return _from_row(row, session.get(DecisionDetailRow, call_id)) if row else None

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
        agent_id: str | None = None,
        session_id: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        after: tuple[datetime, str] | None = None,
    ) -> tuple[list[ToolCallDecision], int]:
        """Filter and page audit rows. Unknown sort keys fall back to created_at.

        ``after`` is a keyset cursor ``(created_at, call_id)`` of the last row already
        seen. It continues a ``created_at`` listing in the requested order, so paging
        stays stable while new decisions arrive. It narrows the page, not ``total``.
        """
        columns = {
            "created_at": DecisionRow.created_at,
            "tool": DecisionRow.tool_name,
            "decision": DecisionRow.decision,
            "risk_tier": DecisionRow.risk_tier,
        }
        column = columns.get(sort, DecisionRow.created_at)
        ordering = column.asc() if order == "asc" else column.desc()
        order_by: list[Any] = [ordering]
        if column is DecisionRow.created_at:
            # call_id breaks created_at ties so keyset paging is total and repeatable.
            order_by.append(
                DecisionRow.call_id.asc() if order == "asc" else DecisionRow.call_id.desc()
            )
        filters = []
        if decision:
            filters.append(DecisionRow.decision == decision)
        if risk_tier:
            filters.append(DecisionRow.risk_tier == risk_tier)
        if tool:
            filters.append(DecisionRow.tool_name == tool)
        if agent_id:
            filters.append(DecisionRow.agent_id == agent_id)
        if session_id:
            filters.append(DecisionDetailRow.session_id == session_id)
        if since is not None:
            filters.append(DecisionRow.created_at >= since)
        if until is not None:
            filters.append(DecisionRow.created_at < until)
        if q:
            # Match q literally: escape LIKE wildcards rather than dropping them, so
            # identifiers such as "agent_default" or "email_send" are searchable.
            escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            like = f"%{escaped}%"
            filters.append(
                or_(
                    DecisionRow.tool_name.ilike(like, escape="\\"),
                    DecisionRow.agent_id.ilike(like, escape="\\"),
                    DecisionRow.policy_id.ilike(like, escape="\\"),
                    DecisionRow.call_id.ilike(like, escape="\\"),
                    DecisionRow.explanation.ilike(like, escape="\\"),
                    DecisionRow.call_id.in_(
                        select(DecisionDetailRow.call_id).where(
                            DecisionDetailRow.reason.ilike(like, escape="\\")
                        )
                    ),
                )
            )
        joined = DecisionRow.__table__.outerjoin(
            DecisionDetailRow.__table__, DecisionRow.call_id == DecisionDetailRow.call_id
        )
        with self.session() as session:
            count_stmt = select(func.count()).select_from(joined)
            stmt = select(DecisionRow, DecisionDetailRow).select_from(joined)
            for clause in filters:
                count_stmt = count_stmt.where(clause)
                stmt = stmt.where(clause)
            total = int(session.scalar(count_stmt) or 0)
            if after is not None and column is DecisionRow.created_at:
                ts, last_id = after
                if order == "asc":
                    past = DecisionRow.created_at > ts
                    tie = DecisionRow.call_id > last_id
                else:
                    past = DecisionRow.created_at < ts
                    tie = DecisionRow.call_id < last_id
                stmt = stmt.where(or_(past, and_(DecisionRow.created_at == ts, tie)))
            pairs = session.execute(stmt.order_by(*order_by).offset(offset).limit(limit)).all()
            return [_from_row(row, detail) for row, detail in pairs if row is not None], total

    def count_by_decision(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for decision in self.list_decisions(limit=10_000):
            key = decision.decision.value
            counts[key] = counts.get(key, 0) + 1
        return counts
