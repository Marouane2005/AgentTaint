"""Confirmation binding: approval is single-use and bound to exact action context.

Binding tuple: (tool, arguments_hash, agent_id, session_id, provenance_context_hash).
Replay, expiry, argument modification, and provenance-context drift all fail closed.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any
from uuid import uuid4

from agenttaint_core.crypto import constant_time_equals, generate_nonce, hmac_sign, hmac_verify
from agenttaint_core.hashing import content_hash
from agenttaint_core.schemas import RiskTier


def _utcnow() -> datetime:
    return datetime.now(UTC)


def canonicalize_arguments(arguments: dict[str, Any]) -> str:
    return json.dumps(arguments, sort_keys=True, default=str)


def arguments_hash(arguments: dict[str, Any]) -> str:
    return content_hash(canonicalize_arguments(arguments))


class ConfirmationStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"
    CONSUMED = "CONSUMED"


@dataclass
class ConfirmationRecord:
    confirmation_id: str
    tool: str
    arguments_hash: str
    arguments_redacted: dict[str, Any]
    agent_id: str
    risk_tier: RiskTier
    explanation: str
    created_at: datetime
    expires_at: datetime
    status: ConfirmationStatus
    nonce: str
    approval_token: str | None = None
    policy_id: str | None = None
    provenance_context_hash: str | None = None
    session_id: str | None = None
    # What the approver is deciding on (exact recipient, URL, path, account), shown only
    # in the approval channel and dropped once the request is resolved.
    targets: dict[str, list[str]] | None = None


class ConfirmationError(PermissionError):
    pass


class ConfirmationQueueFull(ConfirmationError):
    """An agent already has the maximum number of pending confirmations."""


DEFAULT_MAX_PENDING_PER_AGENT = 50


class ConfirmationService:
    """In-memory confirmation binder with locked single-use consume."""

    def __init__(
        self,
        *,
        secret: str,
        default_ttl: timedelta = timedelta(minutes=5),
        max_pending_per_agent: int = DEFAULT_MAX_PENDING_PER_AGENT,
    ) -> None:
        self.secret = secret
        self.default_ttl = default_ttl
        self.max_pending_per_agent = max_pending_per_agent
        self._records: dict[str, ConfirmationRecord] = {}
        self._lock = threading.Lock()

    def request(
        self,
        *,
        tool: str,
        arguments: dict[str, Any],
        agent_id: str,
        risk_tier: RiskTier,
        explanation: str,
        arguments_redacted: dict[str, Any] | None = None,
        policy_id: str | None = None,
        ttl: timedelta | None = None,
        provenance_context_hash: str | None = None,
        session_id: str | None = None,
        targets: dict[str, list[str]] | None = None,
    ) -> ConfirmationRecord:
        now = _utcnow()
        args_hash = arguments_hash(arguments)
        with self._lock:
            pending = []
            for existing in self._records.values():
                if existing.status != ConfirmationStatus.PENDING or existing.agent_id != agent_id:
                    continue
                if existing.expires_at < now:
                    existing.status = ConfirmationStatus.EXPIRED
                    existing.targets = None
                    continue
                pending.append(existing)
            # A retried call re-uses its open request instead of flooding the queue.
            for existing in pending:
                if (
                    existing.tool == tool
                    and existing.arguments_hash == args_hash
                    and existing.provenance_context_hash == provenance_context_hash
                    and existing.session_id == session_id
                ):
                    return existing
            if len(pending) >= self.max_pending_per_agent:
                raise ConfirmationQueueFull(
                    f"agent {agent_id!r} already has {len(pending)} pending confirmations"
                )
            # Insert under the same lock as the checks so concurrent requests cannot
            # overshoot the cap or create duplicate open requests.
            record = ConfirmationRecord(
                confirmation_id=str(uuid4()),
                tool=tool,
                arguments_hash=args_hash,
                arguments_redacted=dict(arguments_redacted or {}),
                agent_id=agent_id,
                risk_tier=risk_tier,
                explanation=explanation,
                created_at=now,
                expires_at=now + (ttl or self.default_ttl),
                status=ConfirmationStatus.PENDING,
                nonce=generate_nonce(),
                policy_id=policy_id,
                provenance_context_hash=provenance_context_hash,
                session_id=session_id,
                targets=targets,
            )
            self._records[record.confirmation_id] = record
        return record

    def _token_payload(self, record: ConfirmationRecord) -> str:
        return json.dumps(
            {
                "confirmation_id": record.confirmation_id,
                "tool": record.tool,
                "arguments_hash": record.arguments_hash,
                "agent_id": record.agent_id,
                "nonce": record.nonce,
                "expires_at": record.expires_at.astimezone(UTC).isoformat(),
                "provenance_context_hash": record.provenance_context_hash,
                "session_id": record.session_id,
            },
            sort_keys=True,
            separators=(",", ":"),
        )

    def approve(self, confirmation_id: str) -> ConfirmationRecord:
        with self._lock:
            record = self._get(confirmation_id)
            self._ensure_pending_fresh(record)
            record.status = ConfirmationStatus.APPROVED
            record.approval_token = hmac_sign(self.secret, self._token_payload(record))
            record.targets = None
            return record

    def deny(self, confirmation_id: str) -> ConfirmationRecord:
        with self._lock:
            record = self._get(confirmation_id)
            self._ensure_pending_fresh(record)
            record.status = ConfirmationStatus.DENIED
            record.targets = None
            record.approval_token = None
            return record

    def consume(
        self,
        *,
        confirmation_id: str,
        tool: str,
        arguments: dict[str, Any],
        agent_id: str,
        approval_token: str | None,
        provenance_context_hash: str | None = None,
        session_id: str | None = None,
    ) -> ConfirmationRecord:
        """Validate binding and atomically consume a single-use approval."""
        with self._lock:
            record = self._get(confirmation_id)
            now = _utcnow()
            if record.expires_at < now:
                record.status = ConfirmationStatus.EXPIRED
                raise ConfirmationError("confirmation expired")
            if record.status == ConfirmationStatus.CONSUMED:
                raise ConfirmationError("confirmation already consumed (replay)")
            if record.status == ConfirmationStatus.DENIED:
                raise ConfirmationError("confirmation was denied")
            if record.status != ConfirmationStatus.APPROVED:
                raise ConfirmationError(f"confirmation not approved ({record.status.value})")
            if record.tool != tool:
                raise ConfirmationError("confirmation tool mismatch")
            if record.agent_id != agent_id:
                raise ConfirmationError("confirmation agent mismatch")
            if record.session_id != session_id:
                raise ConfirmationError("confirmation session mismatch")
            if record.arguments_hash != arguments_hash(arguments):
                raise ConfirmationError(
                    "confirmation arguments mismatch (possible modification after approval)"
                )
            if record.provenance_context_hash is not None:
                if provenance_context_hash != record.provenance_context_hash:
                    raise ConfirmationError("confirmation provenance context mismatch")
            if not approval_token or not record.approval_token:
                raise ConfirmationError("missing approval token")
            if not hmac_verify(self.secret, self._token_payload(record), approval_token):
                raise ConfirmationError("invalid approval token")
            if not constant_time_equals(record.approval_token, approval_token):
                raise ConfirmationError("approval token mismatch")
            # Atomic under lock: only APPROVED → CONSUMED.
            record.status = ConfirmationStatus.CONSUMED
            return record

    def release(self, confirmation_id: str) -> bool:
        """Undo a consume whose action provably never reached the backend.

        Only CONSUMED → APPROVED, and only before expiry. Callers must use this
        solely when the forward step was never started (e.g. cancelled first).
        """
        with self._lock:
            record = self._records.get(confirmation_id)
            if (
                record is None
                or record.status != ConfirmationStatus.CONSUMED
                or record.expires_at < _utcnow()
            ):
                return False
            record.status = ConfirmationStatus.APPROVED
            return True

    def get(self, confirmation_id: str) -> ConfirmationRecord | None:
        with self._lock:
            return self._records.get(confirmation_id)

    def _get(self, confirmation_id: str) -> ConfirmationRecord:
        record = self._records.get(confirmation_id)
        if record is None:
            raise ConfirmationError("unknown confirmation_id")
        return record

    def _ensure_pending_fresh(self, record: ConfirmationRecord) -> None:
        if record.expires_at < _utcnow():
            record.status = ConfirmationStatus.EXPIRED
            raise ConfirmationError("confirmation expired")
        if record.status != ConfirmationStatus.PENDING:
            raise ConfirmationError(f"confirmation not pending ({record.status.value})")
