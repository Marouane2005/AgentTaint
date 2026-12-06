"""Paddle billing server: webhook, license tables, key claim/refresh and an admin list.

Enabled with the site database (``AGENTTAINT_SITE_DB_URL`` or demo mode) and inert
until ``PADDLE_WEBHOOK_SECRET`` and ``AGENTTAINT_LICENSE_SIGNING_KEY`` are set.
Keys are signed offline-verifiable ATP1 keys (see ``agenttaint_pro``); the server
only decides *when* to issue, renew or stop renewing one. A revoked license keeps
working until the ``exp`` of the key it already holds.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from agenttaint_pro import LicenseError, issue_key
from agenttaint_pro.issue import SIGNING_KEY_ENV, private_key_from_base64
from agenttaint_pro.keys import decode_key
from cryptography.exceptions import InvalidSignature
from fastapi import APIRouter, Header, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import BigInteger, DateTime, String, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Mapped, Session, mapped_column

from agenttaint_api.ratelimit import Rule, SlidingWindowLimiter, client_address
from agenttaint_api.site import Base, _require_admin, engine, site_enabled

router = APIRouter()

WEBHOOK_SECRET_ENV = "PADDLE_WEBHOOK_SECRET"
PRICE_ID_ENV = "AGENTTAINT_PRO_PRICE_ID"
DEFAULT_PRICE_ID = "pri_01m7r7zmmk1g29rp2y6t6px3mq"

SIGNATURE_TOLERANCE_S = 300
GRACE_DAYS = 14
FALLBACK_DAYS = 45
MAX_WEBHOOK_BYTES = 1_000_000

STATUS_ACTIVE = "active"
STATUS_PENDING = "pending"
STATUS_REVOKED = "revoked"

_ISSUING_EVENTS = {
    "subscription.created",
    "subscription.activated",
    "subscription.updated",
    "subscription.resumed",
    "subscription.past_due",
}
_REVOKING_EVENTS = {"subscription.canceled", "subscription.paused"}
_PAYING_STATUSES = {"active", "trialing"}

# Always on (unlike the demo-only rules): these endpoints are public and unauthenticated.
LICENSE_LIMITER = SlidingWindowLimiter()
CLAIM_RULE = Rule("license_claim", 10, 300, 60)
REFRESH_RULE = Rule("license_refresh", 20, 600, 60)


class LicenseRow(Base):
    __tablename__ = "agenttaint_licenses"

    lid: Mapped[str] = mapped_column(String(40), primary_key=True)
    paddle_subscription_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    paddle_customer_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    paddle_transaction_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    email: Mapped[str | None] = mapped_column(String(254), nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    key: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    exp: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    last_event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class BillingEvent(Base):
    __tablename__ = "agenttaint_billing_events"

    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    type: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


# --- Paddle signature -----------------------------------------------------------


def parse_signature_header(header: str) -> tuple[int, list[str]] | None:
    """Return (ts, [h1...]) from ``ts=...;h1=...[;h1=...]`` or None when malformed."""
    timestamps: set[str] = set()
    signatures: list[str] = []
    for part in header.split(";"):
        name, sep, value = part.strip().partition("=")
        if not sep:
            return None
        if name == "ts":
            timestamps.add(value)
        elif name == "h1":
            signatures.append(value.strip().lower())
    if len(timestamps) != 1 or not signatures:
        return None
    ts = next(iter(timestamps))
    if not ts.isascii() or not ts.isdigit() or len(ts) > 12:
        return None
    return int(ts), signatures


def verify_paddle_signature(
    header: str | None,
    raw_body: bytes,
    secret: str,
    *,
    now: float | None = None,
    tolerance: int = SIGNATURE_TOLERANCE_S,
) -> bool:
    """Paddle Billing: HMAC-SHA256 of ``ts:raw_body``; any listed ``h1`` may match."""
    if not header or not secret:
        return False
    parsed = parse_signature_header(header)
    if parsed is None:
        return False
    ts, candidates = parsed
    moment = time.time() if now is None else now
    if abs(moment - ts) > tolerance:
        return False
    signed = f"{ts}:".encode("ascii") + raw_body
    expected = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    # Compare every candidate (no early exit) so timing does not reveal which matched.
    matched = False
    for candidate in candidates:
        if hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8")):
            matched = True
    return matched


# --- configuration --------------------------------------------------------------


def expected_price_id() -> str:
    return os.environ.get(PRICE_ID_ENV, "").strip() or DEFAULT_PRICE_ID


def _signing_key() -> str:
    return os.environ.get(SIGNING_KEY_ENV, "").strip()


def _require_enabled() -> None:
    if not site_enabled():
        raise HTTPException(status_code=404, detail="not found")


def _require_durable_db() -> None:
    """The demo host's disk is ephemeral: never keep license rows there."""
    from agenttaint_api.demo import demo_mode

    if demo_mode() and not os.environ.get("AGENTTAINT_SITE_DB_URL", "").strip():
        raise HTTPException(
            status_code=503, detail="billing needs AGENTTAINT_SITE_DB_URL (durable database)"
        )


def _require_issuing() -> None:
    """503 (feature off) unless the signing key is configured."""
    if not _signing_key():
        raise HTTPException(status_code=503, detail="license issuing is not configured")
    _require_durable_db()


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return _as_utc(parsed)


def _exp_from(period_end: datetime | None, now: datetime) -> int:
    """Period end + grace, or now + 45 days when Paddle gave no date."""
    if period_end is not None:
        return int((period_end + timedelta(days=GRACE_DAYS)).timestamp())
    return int((now + timedelta(days=FALLBACK_DAYS)).timestamp())


def _issue(row: LicenseRow) -> None:
    row.key = issue_key(
        sub=row.paddle_customer_id or row.paddle_subscription_id,
        exp=row.exp,
        lid=row.lid,
        private_key=_signing_key(),
    )


# --- webhook --------------------------------------------------------------------


def _item_prices(data: dict[str, Any]) -> set[str]:
    prices: set[str] = set()
    for item in data.get("items") or []:
        if not isinstance(item, dict):
            continue
        price = item.get("price")
        if isinstance(price, dict) and isinstance(price.get("id"), str):
            prices.add(price["id"])
        if isinstance(item.get("price_id"), str):
            prices.add(item["price_id"])
    return prices


def _find(session: Session, subscription_id: str) -> LicenseRow | None:
    return session.scalars(
        select(LicenseRow).where(LicenseRow.paddle_subscription_id == subscription_id)
    ).first()


def _email(data: dict[str, Any]) -> str | None:
    customer = data.get("customer")
    email = customer.get("email") if isinstance(customer, dict) else None
    return email[:254] if isinstance(email, str) and email else None


def _new_row(subscription_id: str, data: dict[str, Any], now: datetime) -> LicenseRow:
    customer = data.get("customer_id")
    return LicenseRow(
        lid=f"lic_{secrets.token_hex(8)}",
        paddle_subscription_id=subscription_id,
        paddle_customer_id=customer if isinstance(customer, str) else None,
        email=_email(data),
        status=STATUS_PENDING,
        exp=0,
        created_at=now,
        updated_at=now,
    )


def _is_stale(row: LicenseRow, occurred: datetime | None) -> bool:
    last = _as_utc(row.last_event_at)
    return occurred is not None and last is not None and occurred < last


def _handle_subscription(
    session: Session, event_type: str, data: dict[str, Any], occurred: datetime | None
) -> str:
    subscription_id = data.get("id")
    if not isinstance(subscription_id, str) or not subscription_id:
        return "ignored_malformed"
    is_pro_price = expected_price_id() in _item_prices(data)
    now = _utcnow()
    row = _find(session, subscription_id)
    if row is None and not is_pro_price:
        return "ignored_price"
    if row is not None and _is_stale(row, occurred):
        return "ignored_stale"
    status = data.get("status")

    # A known subscription whose items no longer include the Pro price (plan change, item
    # removed) is no longer entitled, so it is revoked rather than left active.
    if not is_pro_price or event_type in _REVOKING_EVENTS or status in {"canceled", "paused"}:
        if row is None:
            return "ignored_unknown_subscription"
        row.status = STATUS_REVOKED
    elif event_type in _ISSUING_EVENTS and status in _PAYING_STATUSES:
        if row is None:
            row = _new_row(subscription_id, data, now)
            session.add(row)
        next_billed = _parse_time(data.get("next_billed_at"))
        exp = _exp_from(next_billed, now)
        if row.status != STATUS_ACTIVE or row.key is None or exp != row.exp:
            row.exp = exp
            _issue(row)
        row.status = STATUS_ACTIVE
        row.email = row.email or _email(data)
    elif event_type in _ISSUING_EVENTS and status == "past_due":
        if row is None:
            return "ignored_unknown_subscription"
        due = _parse_time(data.get("next_billed_at")) or now
        if now > due + timedelta(days=GRACE_DAYS):
            row.status = STATUS_REVOKED
        # Within grace: keep the license and the key it holds, but never extend it.
    else:
        return "ignored_status"

    row.updated_at = now
    row.last_event_at = occurred or now
    return "applied"


def _handle_transaction(session: Session, data: dict[str, Any], occurred: datetime | None) -> str:
    subscription_id = data.get("subscription_id")
    transaction_id = data.get("id")
    if not isinstance(subscription_id, str) or not isinstance(transaction_id, str):
        return "ignored_no_subscription"
    if expected_price_id() not in _item_prices(data):
        return "ignored_price"
    now = _utcnow()
    row = _find(session, subscription_id)
    if row is None:
        # The transaction can arrive before subscription.created: remember the link.
        row = _new_row(subscription_id, data, now)
        session.add(row)
    if not row.paddle_transaction_id:
        row.paddle_transaction_id = transaction_id
    if row.status == STATUS_ACTIVE:
        period = data.get("billing_period")
        ends = _parse_time(period.get("ends_at")) if isinstance(period, dict) else None
        exp = _exp_from(ends, now)
        if exp > row.exp:
            row.exp = exp
            _issue(row)
    row.updated_at = now
    return "applied"


def process_event(session: Session, event: dict[str, Any]) -> str:
    """Apply one verified, not-yet-seen event; return an outcome label."""
    event_type = str(event.get("event_type") or "")
    data = event.get("data")
    if not isinstance(data, dict):
        return "ignored_malformed"
    occurred = _parse_time(event.get("occurred_at"))
    if event_type in _ISSUING_EVENTS | _REVOKING_EVENTS:
        return _handle_subscription(session, event_type, data, occurred)
    if event_type == "transaction.completed":
        return _handle_transaction(session, data, occurred)
    return "ignored_event"


@router.post("/api/v1/billing/paddle/webhook")
async def paddle_webhook(
    request: Request,
    paddle_signature: str | None = Header(default=None, alias="Paddle-Signature"),
) -> dict[str, Any]:
    _require_enabled()
    secret = os.environ.get(WEBHOOK_SECRET_ENV, "").strip()
    if not secret or not _signing_key():
        raise HTTPException(status_code=503, detail="billing is not configured")
    _require_durable_db()
    if not paddle_signature:
        raise HTTPException(status_code=400, detail="missing Paddle-Signature header")
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MAX_WEBHOOK_BYTES:
        raise HTTPException(status_code=413, detail="payload too large")
    raw = await request.body()
    if len(raw) > MAX_WEBHOOK_BYTES:
        raise HTTPException(status_code=413, detail="payload too large")
    if not verify_paddle_signature(paddle_signature, raw, secret):
        raise HTTPException(status_code=401, detail="invalid signature")
    try:
        event = json.loads(raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="payload is not valid JSON") from exc
    event_id = event.get("event_id") if isinstance(event, dict) else None
    if not isinstance(event_id, str) or not event_id or len(event_id) > 64:
        raise HTTPException(status_code=400, detail="payload has no event_id")

    # Two events for one new subscription can race on the unique subscription id. The loser
    # rolls back (effects and event row together) and runs again against the winner's row.
    for _attempt in range(3):
        with Session(engine()) as session:
            if session.get(BillingEvent, event_id) is not None:
                return {"ok": True, "duplicate": True}
            try:
                outcome = process_event(session, event)
            except LicenseError as exc:
                # Nothing was committed: a non-2xx makes Paddle retry once the key is fixed.
                session.rollback()
                raise HTTPException(
                    status_code=503, detail=f"could not issue a key: {exc}"
                ) from exc
            session.add(
                BillingEvent(
                    event_id=event_id,
                    type=str(event.get("event_type") or "")[:64],
                    outcome=outcome,
                    received_at=_utcnow(),
                )
            )
            try:
                session.commit()
            except IntegrityError:
                session.rollback()
                continue
            return {"ok": True, "duplicate": False, "outcome": outcome}
    raise HTTPException(status_code=503, detail="concurrent update; please retry")


# --- claim / refresh / admin ----------------------------------------------------


def _limit(rule: Rule, request: Request) -> None:
    wait = LICENSE_LIMITER.check(rule, client_address(request))
    if wait > 0:
        raise HTTPException(
            status_code=429,
            detail="Too many requests. Please slow down.",
            headers={"Retry-After": str(max(1, int(wait) + 1))},
        )


def _is_live(row: LicenseRow) -> bool:
    return row.status == STATUS_ACTIVE and row.key is not None and row.exp > time.time()


@router.get("/api/v1/billing/license/claim")
def claim_license(
    request: Request,
    transaction_id: str = Query(min_length=8, max_length=64, pattern=r"^[A-Za-z0-9_\-]+$"),
) -> dict[str, Any]:
    """Hand the key to the buyer after checkout: only for an active, matching transaction."""
    _require_enabled()
    _limit(CLAIM_RULE, request)
    with Session(engine()) as session:
        row = session.scalars(
            select(LicenseRow).where(LicenseRow.paddle_transaction_id == transaction_id)
        ).first()
        if row is None or not _is_live(row):
            # Same answer for unknown, pending and revoked: nothing to learn here.
            raise HTTPException(status_code=404, detail="no active license for that transaction")
        return {
            "key": row.key,
            "lid": row.lid,
            "expires_at": datetime.fromtimestamp(row.exp, tz=UTC).isoformat(),
        }


class RefreshRequest(BaseModel):
    lid: str = Field(min_length=1, max_length=40)
    key: str = Field(min_length=1, max_length=4096)


def _signed_by_us(key: str) -> dict[str, Any]:
    """Check the signature only. Expiry is ignored: an expired key may still be renewed."""
    try:
        public = private_key_from_base64(_signing_key()).public_key()
    except LicenseError as exc:
        # A bad server-side signing key is our fault, not the customer's.
        raise HTTPException(status_code=503, detail="license signing is not configured") from exc
    try:
        payload_bytes, payload, signature = decode_key(key)
        public.verify(signature, payload_bytes)
    except (LicenseError, InvalidSignature) as exc:
        raise HTTPException(status_code=401, detail="license key is not valid") from exc
    return payload


@router.post("/api/v1/billing/license/refresh")
def refresh_license(body: RefreshRequest, request: Request) -> dict[str, Any]:
    _require_enabled()
    _limit(REFRESH_RULE, request)
    _require_issuing()
    payload = _signed_by_us(body.key)
    if payload.get("lid") != body.lid:
        raise HTTPException(status_code=401, detail="license key is not valid")
    with Session(engine()) as session:
        row = session.get(LicenseRow, body.lid)
        if row is None:
            raise HTTPException(status_code=404, detail="unknown license")
        if row.status == STATUS_REVOKED or row.exp <= time.time():
            raise HTTPException(status_code=410, detail="license is no longer active")
        if row.status != STATUS_ACTIVE:
            raise HTTPException(status_code=404, detail="unknown license")
        _issue(row)
        row.updated_at = _utcnow()
        session.commit()
        return {
            "key": row.key,
            "lid": row.lid,
            "expires_at": datetime.fromtimestamp(row.exp, tz=UTC).isoformat(),
        }


@router.get("/api/v1/billing/licenses")
def list_licenses(
    x_agenttaint_admin: str | None = Header(default=None, alias="X-AgentTaint-Admin"),
) -> dict[str, Any]:
    _require_enabled()
    _require_admin(x_agenttaint_admin)
    with Session(engine()) as session:
        rows = session.scalars(select(LicenseRow).order_by(LicenseRow.created_at.desc())).all()
        items = [
            {
                "lid": r.lid,
                "status": r.status,
                "email": r.email,
                "paddle_subscription_id": r.paddle_subscription_id,
                "paddle_customer_id": r.paddle_customer_id,
                "key_suffix": r.key[-6:] if r.key else None,
                "expires_at": (
                    datetime.fromtimestamp(r.exp, tz=UTC).isoformat() if r.exp else None
                ),
                "created_at": _as_utc(r.created_at).isoformat() if r.created_at else None,
                "updated_at": _as_utc(r.updated_at).isoformat() if r.updated_at else None,
            }
            for r in rows
        ]
    return {"count": len(items), "licenses": items}
