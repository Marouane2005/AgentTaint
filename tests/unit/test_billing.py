"""Paddle webhook, license issuing, claim/refresh and the admin list."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from agenttaint_api import billing, site
from agenttaint_api import state as state_mod
from agenttaint_api.app import app
from agenttaint_pro import verify_key
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

SECRET = "pdl_ntfset_test_secret_value"
ADMIN = "a" * 40
PRICE = billing.DEFAULT_PRICE_ID
GRACE = billing.GRACE_DAYS * 86400

_ENV = (
    "AGENTTAINT_LICENSE_KEY",
    "AGENTTAINT_PRO_PRICE_ID",
    "AGENTTAINT_DEMO_MODE",
    "AGENTTAINT_DASHBOARD_TOKEN",
    "AGENTTAINT_APPROVER_TOKEN",
    "AGENTTAINT_API_AUTH",
    "AGENTTAINT_DATABASE_URL",
)


def _b64_private(key: Ed25519PrivateKey) -> str:
    raw = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    return base64.b64encode(raw).decode()


def _b64_public(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


@pytest.fixture
def signing() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def client(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, signing: Ed25519PrivateKey
) -> Iterator[TestClient]:
    for name in _ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("AGENTTAINT_SITE_DB_URL", f"sqlite+pysqlite:///{tmp_path / 'site.db'}")
    monkeypatch.setenv("AGENTTAINT_ADMIN_TOKEN", ADMIN)
    monkeypatch.setenv("PADDLE_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("AGENTTAINT_LICENSE_SIGNING_KEY", _b64_private(signing))
    monkeypatch.setenv("AGENTTAINT_LICENSE_PUBLIC_KEY", _b64_public(signing))
    site.reset_engine_for_tests()
    billing.LICENSE_LIMITER.reset()
    yield TestClient(app)
    site.reset_engine_for_tests()
    billing.LICENSE_LIMITER.reset()


def signature(body: bytes, *, ts: int | None = None, secret: str = SECRET) -> str:
    stamp = int(time.time()) if ts is None else ts
    digest = hmac.new(secret.encode(), f"{stamp}:".encode() + body, hashlib.sha256).hexdigest()
    return f"ts={stamp};h1={digest}"


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sub_event(
    event_id: str,
    event_type: str = "subscription.activated",
    *,
    sub: str = "sub_01aaa",
    status: str = "active",
    next_billed: datetime | None = None,
    price: str = PRICE,
    occurred: datetime | None = None,
) -> dict[str, Any]:
    return {
        "event_id": event_id,
        "event_type": event_type,
        "occurred_at": _iso(occurred or datetime.now(UTC)),
        "data": {
            "id": sub,
            "status": status,
            "customer_id": "ctm_01aaa",
            "next_billed_at": _iso(next_billed) if next_billed else None,
            "items": [{"price": {"id": price}, "quantity": 1}],
        },
    }


def txn_event(
    event_id: str,
    *,
    txn: str = "txn_01aaaaaaaaaaaa",
    sub: str = "sub_01aaa",
    ends: datetime | None = None,
    price: str = PRICE,
) -> dict[str, Any]:
    return {
        "event_id": event_id,
        "event_type": "transaction.completed",
        "occurred_at": _iso(datetime.now(UTC)),
        "data": {
            "id": txn,
            "subscription_id": sub,
            "customer_id": "ctm_01aaa",
            "billing_period": {"ends_at": _iso(ends)} if ends else None,
            "items": [{"price": {"id": price}}],
        },
    }


def send(client: TestClient, event: dict[str, Any], **kw: Any) -> Any:
    body = json.dumps(event).encode()
    return client.post(
        "/api/v1/billing/paddle/webhook",
        content=body,
        headers={"Paddle-Signature": signature(body, **kw), "Content-Type": "application/json"},
    )


def licenses(client: TestClient) -> list[dict[str, Any]]:
    reply = client.get("/api/v1/billing/licenses", headers={"X-AgentTaint-Admin": ADMIN})
    assert reply.status_code == 200
    return reply.json()["licenses"]


def stored_key(sub: str = "sub_01aaa") -> str:
    with Session(site.engine()) as session:
        row = session.query(billing.LicenseRow).filter_by(paddle_subscription_id=sub).one()
        assert row.key is not None
        return row.key


def in_days(days: float) -> datetime:
    return datetime.now(UTC) + timedelta(days=days)


# --- signature ----------------------------------------------------------------


def test_valid_signature_is_accepted(client: TestClient) -> None:
    reply = send(client, sub_event("evt_1", next_billed=in_days(30)))
    assert reply.status_code == 200
    assert reply.json() == {"ok": True, "duplicate": False, "outcome": "applied"}


def test_missing_signature_header_is_rejected(client: TestClient) -> None:
    reply = client.post("/api/v1/billing/paddle/webhook", content=b"{}")
    assert reply.status_code == 400
    assert licenses(client) == []


def test_bad_signature_is_rejected(client: TestClient) -> None:
    body = json.dumps(sub_event("evt_1", next_billed=in_days(30))).encode()
    for header in (
        signature(body, secret="not-the-secret"),
        "ts=1;h1=deadbeef",
        f"ts={int(time.time())};h1=",
        "garbage",
        f"ts={int(time.time())}",  # no h1
        f"h1=abc;ts={int(time.time())};ts={int(time.time()) + 1}",  # two timestamps
    ):
        reply = client.post(
            "/api/v1/billing/paddle/webhook", content=body, headers={"Paddle-Signature": header}
        )
        assert reply.status_code == 401, header
    assert licenses(client) == []


def test_tampered_body_is_rejected(client: TestClient) -> None:
    body = json.dumps(sub_event("evt_1", next_billed=in_days(30))).encode()
    header = signature(body)
    reply = client.post(
        "/api/v1/billing/paddle/webhook",
        content=body.replace(b"active", b"actove"),
        headers={"Paddle-Signature": header},
    )
    assert reply.status_code == 401


def test_stale_and_future_timestamps_are_rejected(client: TestClient) -> None:
    event = sub_event("evt_1", next_billed=in_days(30))
    now = int(time.time())
    assert send(client, event, ts=now - 301).status_code == 401
    assert send(client, event, ts=now + 301).status_code == 401
    assert send(client, event, ts=now - 290).status_code == 200


def test_multiple_h1_values_any_may_match(client: TestClient) -> None:
    body = json.dumps(sub_event("evt_1", next_billed=in_days(30))).encode()
    good = signature(body)
    stamp, _, digest = good.partition(";h1=")
    rotated = f"{stamp};h1={'0' * 64};h1={digest}"
    reply = client.post(
        "/api/v1/billing/paddle/webhook", content=body, headers={"Paddle-Signature": rotated}
    )
    assert reply.status_code == 200


def test_signature_uses_exact_raw_bytes(client: TestClient) -> None:
    """Whitespace in the body matters: re-serialised JSON would not verify."""
    event = sub_event("evt_1", next_billed=in_days(30))
    body = json.dumps(event, indent=2).encode()
    reply = client.post(
        "/api/v1/billing/paddle/webhook",
        content=body,
        headers={"Paddle-Signature": signature(body)},
    )
    assert reply.status_code == 200


def test_unconfigured_server_answers_503(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    event = sub_event("evt_1", next_billed=in_days(30))
    monkeypatch.delenv("PADDLE_WEBHOOK_SECRET")
    assert send(client, event).status_code == 503
    monkeypatch.setenv("PADDLE_WEBHOOK_SECRET", SECRET)
    monkeypatch.delenv("AGENTTAINT_LICENSE_SIGNING_KEY")
    assert send(client, event).status_code == 503
    assert licenses(client) == []


def test_demo_host_without_durable_db_refuses_billing(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTTAINT_DEMO_MODE", "1")
    monkeypatch.delenv("AGENTTAINT_SITE_DB_URL")
    assert send(client, sub_event("evt_1", next_billed=in_days(30))).status_code == 503


def test_webhook_is_reachable_when_dashboard_auth_is_required(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTTAINT_DASHBOARD_TOKEN", "t" * 32)
    monkeypatch.setenv("AGENTTAINT_API_AUTH", "required")
    # Paddle holds no dashboard token: it reaches the webhook's own HMAC check.
    assert client.post("/api/v1/billing/paddle/webhook", content=b"{}").status_code == 400
    assert send(client, sub_event("evt_1", next_billed=in_days(30))).status_code == 200
    # Everything else under /api/ is still behind the dashboard token.
    assert client.get("/api/v1/decisions").status_code == 401


# --- issuing ------------------------------------------------------------------


def test_activation_issues_a_verifiable_key(client: TestClient, signing: Ed25519PrivateKey) -> None:
    billed = in_days(30).replace(microsecond=0)
    assert send(client, sub_event("evt_1", next_billed=billed)).status_code == 200
    [row] = licenses(client)
    assert row["status"] == "active"
    assert row["paddle_subscription_id"] == "sub_01aaa"
    key = stored_key()
    lic = verify_key(key, public_key=signing.public_key())
    assert lic.exp == int(billed.timestamp()) + GRACE
    assert lic.sub == "ctm_01aaa"
    assert lic.lid == row["lid"]
    assert lic.features >= {"history", "policies", "reports"}


def test_missing_next_billed_at_falls_back_to_45_days(client: TestClient) -> None:
    before = time.time()
    send(client, sub_event("evt_1", next_billed=None))
    exp = verify_key(stored_key()).exp
    assert int(before) + 45 * 86400 <= exp <= time.time() + 45 * 86400 + 1


@pytest.mark.parametrize(
    "event_type", ["subscription.created", "subscription.updated", "subscription.resumed"]
)
def test_every_issuing_event_type_issues(client: TestClient, event_type: str) -> None:
    send(client, sub_event("evt_1", event_type, next_billed=in_days(30)))
    assert [r["status"] for r in licenses(client)] == ["active"]


def test_trialing_subscription_gets_a_key(client: TestClient) -> None:
    send(client, sub_event("evt_1", status="trialing", next_billed=in_days(10)))
    assert [r["status"] for r in licenses(client)] == ["active"]


def test_other_price_ids_are_ignored(client: TestClient) -> None:
    reply = send(client, sub_event("evt_1", price="pri_other", next_billed=in_days(30)))
    assert reply.status_code == 200
    assert reply.json()["outcome"] == "ignored_price"
    assert licenses(client) == []


def test_price_id_can_be_configured(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTTAINT_PRO_PRICE_ID", "pri_custom")
    send(client, sub_event("evt_1", price=PRICE, next_billed=in_days(30)))
    assert licenses(client) == []
    send(client, sub_event("evt_2", price="pri_custom", next_billed=in_days(30)))
    assert len(licenses(client)) == 1


def test_unknown_events_are_acknowledged_and_ignored(client: TestClient) -> None:
    for i, event_type in enumerate(["customer.updated", "adjustment.created", "nonsense"]):
        event = {"event_id": f"evt_{i}", "event_type": event_type, "data": {"id": "x"}}
        reply = send(client, event)
        assert reply.status_code == 200
        assert reply.json()["outcome"] == "ignored_event"
    assert licenses(client) == []


def test_idempotent_on_event_id(client: TestClient) -> None:
    event = sub_event("evt_dup", next_billed=in_days(30))
    first = send(client, event)
    key = stored_key()
    second = send(client, event)
    assert first.json()["duplicate"] is False
    assert second.status_code == 200
    assert second.json() == {"ok": True, "duplicate": True}
    assert len(licenses(client)) == 1
    assert stored_key() == key
    with Session(site.engine()) as session:
        assert session.query(billing.BillingEvent).count() == 1


def test_concurrent_delivery_of_the_same_event_is_applied_once(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = billing.process_event
    raced: list[bool] = []

    def racing(session: Session, event: dict[str, Any]) -> str:
        outcome = real(session, event)
        if not raced:  # a second worker records the same event before this one commits
            raced.append(True)
            with Session(site.engine()) as other:
                other.add(
                    billing.BillingEvent(
                        event_id=event["event_id"],
                        type="x",
                        outcome="applied",
                        received_at=datetime.now(UTC),
                    )
                )
                other.commit()
        return outcome

    monkeypatch.setattr(billing, "process_event", racing)
    reply = send(client, sub_event("evt_race", next_billed=in_days(30)))
    assert reply.status_code == 200 and reply.json() == {"ok": True, "duplicate": True}
    assert licenses(client) == []  # this worker's effects were rolled back with its event row


def test_replayed_event_does_not_undo_a_later_cancel(client: TestClient) -> None:
    activated = sub_event("evt_1", next_billed=in_days(30))
    send(client, activated)
    send(client, sub_event("evt_2", "subscription.canceled", status="canceled"))
    send(client, activated)  # Paddle retry of an event already processed
    assert [r["status"] for r in licenses(client)] == ["revoked"]


def test_cancel_revokes_but_issued_key_still_verifies_until_exp(client: TestClient) -> None:
    send(client, sub_event("evt_1", next_billed=in_days(30)))
    key = stored_key()
    lid = licenses(client)[0]["lid"]
    reply = send(client, sub_event("evt_2", "subscription.canceled", status="canceled"))
    assert reply.status_code == 200
    assert [r["status"] for r in licenses(client)] == ["revoked"]
    assert verify_key(key).lid == lid  # offline key keeps working until its own expiry
    refreshed = client.post("/api/v1/billing/license/refresh", json={"lid": lid, "key": key})
    assert refreshed.status_code == 410


def test_pause_revokes_and_resume_reissues(client: TestClient) -> None:
    send(client, sub_event("evt_1", next_billed=in_days(30)))
    send(client, sub_event("evt_2", "subscription.paused", status="paused"))
    assert [r["status"] for r in licenses(client)] == ["revoked"]
    send(client, sub_event("evt_3", "subscription.resumed", next_billed=in_days(30)))
    assert [r["status"] for r in licenses(client)] == ["active"]


def test_updated_event_with_canceled_status_revokes(client: TestClient) -> None:
    send(client, sub_event("evt_1", next_billed=in_days(30)))
    send(client, sub_event("evt_2", "subscription.updated", status="canceled"))
    assert [r["status"] for r in licenses(client)] == ["revoked"]


def test_cancel_without_the_pro_price_still_revokes_a_known_subscription(
    client: TestClient,
) -> None:
    send(client, sub_event("evt_1", next_billed=in_days(30)))
    lid = licenses(client)[0]["lid"]
    key = stored_key()
    send(client, sub_event("evt_2", "subscription.canceled", status="canceled", price="pri_other"))
    assert [r["status"] for r in licenses(client)] == ["revoked"]
    refreshed = client.post("/api/v1/billing/license/refresh", json={"lid": lid, "key": key})
    assert refreshed.status_code == 410


def test_plan_change_away_from_pro_revokes(client: TestClient) -> None:
    send(client, sub_event("evt_1", next_billed=in_days(30)))
    send(client, sub_event("evt_2", "subscription.updated", price="pri_other"))
    assert [r["status"] for r in licenses(client)] == ["revoked"]


def test_cancel_for_unknown_subscription_is_ignored(client: TestClient) -> None:
    reply = send(client, sub_event("evt_1", "subscription.canceled", status="canceled"))
    assert reply.status_code == 200
    assert licenses(client) == []


def test_stale_event_cannot_resurrect_a_canceled_license(client: TestClient) -> None:
    t0 = datetime.now(UTC) - timedelta(hours=2)
    send(client, sub_event("evt_1", next_billed=in_days(30), occurred=t0))
    send(
        client,
        sub_event(
            "evt_2",
            "subscription.canceled",
            status="canceled",
            occurred=t0 + timedelta(hours=1),
        ),
    )
    late = send(
        client,
        sub_event(
            "evt_3",
            "subscription.updated",
            next_billed=in_days(30),
            occurred=t0 + timedelta(minutes=30),
        ),
    )
    assert late.json()["outcome"] == "ignored_stale"
    assert [r["status"] for r in licenses(client)] == ["revoked"]


def test_past_due_keeps_license_inside_grace_and_revokes_after(client: TestClient) -> None:
    send(client, sub_event("evt_1", next_billed=in_days(30)))
    key = stored_key()
    send(
        client,
        sub_event("evt_2", "subscription.updated", status="past_due", next_billed=in_days(-3)),
    )
    assert [r["status"] for r in licenses(client)] == ["active"]
    assert stored_key() == key  # never extended while unpaid
    send(
        client,
        sub_event("evt_3", "subscription.past_due", status="past_due", next_billed=in_days(-20)),
    )
    assert [r["status"] for r in licenses(client)] == ["revoked"]


def test_transaction_completed_renews_exp(client: TestClient) -> None:
    send(client, sub_event("evt_1", next_billed=in_days(2)))
    first = verify_key(stored_key()).exp
    ends = in_days(32).replace(microsecond=0)
    reply = send(client, txn_event("evt_2", ends=ends))
    assert reply.status_code == 200
    renewed = verify_key(stored_key())
    assert renewed.exp == int(ends.timestamp()) + GRACE
    assert renewed.exp > first
    assert renewed.lid == licenses(client)[0]["lid"]


def test_transaction_does_not_renew_a_revoked_license(client: TestClient) -> None:
    send(client, sub_event("evt_1", next_billed=in_days(2)))
    send(client, sub_event("evt_2", "subscription.canceled", status="canceled"))
    key = stored_key()
    send(client, txn_event("evt_3", ends=in_days(60)))
    assert stored_key() == key
    assert [r["status"] for r in licenses(client)] == ["revoked"]


def test_transaction_for_other_price_or_without_subscription_is_ignored(
    client: TestClient,
) -> None:
    send(client, sub_event("evt_1", next_billed=in_days(2)))
    key = stored_key()
    send(client, txn_event("evt_2", price="pri_other", ends=in_days(60)))
    one_off = txn_event("evt_3", ends=in_days(60))
    one_off["data"]["subscription_id"] = None
    assert send(client, one_off).status_code == 200
    assert stored_key() == key


def test_transaction_arriving_before_subscription_is_linked(client: TestClient) -> None:
    send(client, txn_event("evt_1", ends=in_days(30)))
    assert [r["status"] for r in licenses(client)] == ["pending"]
    assert (
        client.get("/api/v1/billing/license/claim?transaction_id=txn_01aaaaaaaaaaaa").status_code
        == 404
    )
    send(client, sub_event("evt_2", "subscription.created", next_billed=in_days(30)))
    assert [r["status"] for r in licenses(client)] == ["active"]
    claim = client.get("/api/v1/billing/license/claim?transaction_id=txn_01aaaaaaaaaaaa")
    assert claim.status_code == 200


# --- claim --------------------------------------------------------------------


def test_claim_returns_key_for_active_license_with_matching_transaction(
    client: TestClient,
) -> None:
    send(client, sub_event("evt_1", next_billed=in_days(30)))
    send(client, txn_event("evt_2", ends=in_days(30)))
    reply = client.get("/api/v1/billing/license/claim?transaction_id=txn_01aaaaaaaaaaaa")
    assert reply.status_code == 200
    body = reply.json()
    assert verify_key(body["key"]).lid == body["lid"]
    assert body["key"] == stored_key()


def test_claim_is_404_for_unknown_revoked_or_unlinked(client: TestClient) -> None:
    claim = "/api/v1/billing/license/claim?transaction_id="
    assert client.get(claim + "txn_01unknownunknown").status_code == 404
    send(client, sub_event("evt_1", next_billed=in_days(30)))  # active, no transaction yet
    assert client.get(claim + "txn_01aaaaaaaaaaaa").status_code == 404
    send(client, txn_event("evt_2", ends=in_days(30)))
    assert client.get(claim + "txn_01aaaaaaaaaaaa").status_code == 200
    send(client, sub_event("evt_3", "subscription.canceled", status="canceled"))
    reply = client.get(claim + "txn_01aaaaaaaaaaaa")
    assert reply.status_code == 404
    assert "key" not in reply.text


def test_claim_rejects_malformed_transaction_ids(client: TestClient) -> None:
    for bad in ("short", "x" * 65, "txn_01'; drop table", "txn 01 aaaaaaaa"):
        assert (
            client.get("/api/v1/billing/license/claim", params={"transaction_id": bad}).status_code
            == 422
        )


def test_claim_is_rate_limited(client: TestClient) -> None:
    claim = "/api/v1/billing/license/claim?transaction_id=txn_01unknownunknown"
    codes = [client.get(claim).status_code for _ in range(12)]
    assert codes[:10] == [404] * 10
    assert codes[10:] == [429, 429]
    assert client.get(claim).headers["retry-after"].isdigit()


# --- refresh ------------------------------------------------------------------


def _active(client: TestClient) -> tuple[str, str]:
    send(client, sub_event("evt_1", next_billed=in_days(30)))
    return licenses(client)[0]["lid"], stored_key()


def test_refresh_returns_a_fresh_key_for_active_license(client: TestClient) -> None:
    lid, key = _active(client)
    reply = client.post("/api/v1/billing/license/refresh", json={"lid": lid, "key": key})
    assert reply.status_code == 200
    assert verify_key(reply.json()["key"]).lid == lid


def test_refresh_works_with_an_expired_key(client: TestClient, signing: Ed25519PrivateKey) -> None:
    from agenttaint_pro import issue_key

    lid, _ = _active(client)
    expired = issue_key(
        sub="ctm_01aaa",
        exp=int(time.time()) - 60,
        iat=int(time.time()) - 86400,
        lid=lid,
        private_key=signing,
    )
    reply = client.post("/api/v1/billing/license/refresh", json={"lid": lid, "key": expired})
    assert reply.status_code == 200
    assert verify_key(reply.json()["key"]).exp > time.time()


def test_refresh_rejects_bad_keys(client: TestClient, signing: Ed25519PrivateKey) -> None:
    from agenttaint_pro import issue_key

    lid, key = _active(client)
    stranger = Ed25519PrivateKey.generate()
    forged = issue_key(sub="x", exp=int(time.time()) + 999, lid=lid, private_key=stranger)
    other_lid = issue_key(sub="x", exp=int(time.time()) + 999, lid="lic_other", private_key=signing)
    refresh = "/api/v1/billing/license/refresh"
    assert client.post(refresh, json={"lid": lid, "key": forged}).status_code == 401
    assert client.post(refresh, json={"lid": lid, "key": "ATP1.bad.bad"}).status_code == 401
    assert client.post(refresh, json={"lid": lid, "key": key[:-3] + "AAA"}).status_code == 401
    # Signed by us but for another license id than the one claimed.
    assert client.post(refresh, json={"lid": lid, "key": other_lid}).status_code == 401
    # Signed by us, license id unknown to this database.
    assert client.post(refresh, json={"lid": "lic_other", "key": other_lid}).status_code == 404


def test_refresh_is_503_without_signing_key(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    lid, key = _active(client)
    monkeypatch.delenv("AGENTTAINT_LICENSE_SIGNING_KEY")
    reply = client.post("/api/v1/billing/license/refresh", json={"lid": lid, "key": key})
    assert reply.status_code == 503


def test_refresh_is_503_with_a_malformed_signing_key(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    lid, key = _active(client)
    monkeypatch.setenv("AGENTTAINT_LICENSE_SIGNING_KEY", "not-a-key")
    reply = client.post("/api/v1/billing/license/refresh", json={"lid": lid, "key": key})
    assert reply.status_code == 503


def test_refresh_is_410_when_license_has_lapsed(client: TestClient) -> None:
    lid, key = _active(client)
    with Session(site.engine()) as session:
        row = session.get(billing.LicenseRow, lid)
        assert row is not None
        row.exp = int(time.time()) - 10
        session.commit()
    reply = client.post("/api/v1/billing/license/refresh", json={"lid": lid, "key": key})
    assert reply.status_code == 410


# --- admin list ---------------------------------------------------------------


def test_admin_list_requires_the_admin_token(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    url = "/api/v1/billing/licenses"
    assert client.get(url).status_code == 401
    assert client.get(url, headers={"X-AgentTaint-Admin": "wrong" * 8}).status_code == 401
    monkeypatch.setenv("AGENTTAINT_ADMIN_TOKEN", "short")
    assert client.get(url, headers={"X-AgentTaint-Admin": "short"}).status_code == 503


def test_admin_list_never_includes_full_keys(client: TestClient) -> None:
    send(client, sub_event("evt_1", next_billed=in_days(30)))
    key = stored_key()
    reply = client.get("/api/v1/billing/licenses", headers={"X-AgentTaint-Admin": ADMIN})
    assert reply.status_code == 200
    assert key not in reply.text
    assert "ATP1." not in reply.text
    [row] = reply.json()["licenses"]
    assert row["key_suffix"] == key[-6:]
    assert "key" not in row


def test_billing_routes_are_404_without_a_site_database(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGENTTAINT_SITE_DB_URL")
    state_mod.reset_state_for_tests()
    assert (
        client.get("/api/v1/billing/license/claim?transaction_id=txn_01aaaaaaaa").status_code == 404
    )
    assert (
        client.get("/api/v1/billing/licenses", headers={"X-AgentTaint-Admin": ADMIN}).status_code
        == 404
    )
    assert send(client, sub_event("evt_1")).status_code == 404
