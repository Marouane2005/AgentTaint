"""Billing and Pro tables on Postgres (run in CI against the postgres service container)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from agenttaint_api import billing, site
from agenttaint_api.app import app
from agenttaint_pro import issue_key, verify_key
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import text

pytestmark = pytest.mark.postgres

SECRET = "pdl_ntfset_postgres_test"
ADMIN = "a" * 40
POLICY = "engine: cedar\nconfirm_untrusted_influence: true\n"


@pytest.fixture
def pg_url() -> str:
    url = os.environ.get("AGENTTAINT_TEST_POSTGRES_URL", "").strip()
    if not url:
        pytest.skip("AGENTTAINT_TEST_POSTGRES_URL not set")
    pytest.importorskip("psycopg")
    assert url.startswith("postgresql"), "AGENTTAINT_TEST_POSTGRES_URL must be a Postgres URL"
    return url


@pytest.fixture
def signing() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def client(
    pg_url: str, signing: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> Iterator[TestClient]:
    raw_private = signing.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    raw_public = signing.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    for name in ("AGENTTAINT_DEMO_MODE", "AGENTTAINT_API_AUTH", "AGENTTAINT_DASHBOARD_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AGENTTAINT_SITE_DB_URL", pg_url)
    monkeypatch.setenv("AGENTTAINT_ADMIN_TOKEN", ADMIN)
    monkeypatch.setenv("PADDLE_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("AGENTTAINT_LICENSE_SIGNING_KEY", base64.b64encode(raw_private).decode())
    monkeypatch.setenv("AGENTTAINT_LICENSE_PUBLIC_KEY", base64.b64encode(raw_public).decode())
    site.reset_engine_for_tests()
    billing.LICENSE_LIMITER.reset()
    yield TestClient(app)
    site.reset_engine_for_tests()


def _send(client: TestClient, event: dict[str, object]) -> dict[str, object]:
    body = json.dumps(event).encode()
    ts = int(time.time())
    digest = hmac.new(SECRET.encode(), f"{ts}:".encode() + body, hashlib.sha256).hexdigest()
    reply = client.post(
        "/api/v1/billing/paddle/webhook",
        content=body,
        headers={"Paddle-Signature": f"ts={ts};h1={digest}"},
    )
    assert reply.status_code == 200, reply.text
    return reply.json()


def _event(event_id: str, event_type: str, sub: str, **data: object) -> dict[str, object]:
    billed = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    return {
        "event_id": event_id,
        "event_type": event_type,
        "occurred_at": datetime.now(UTC).isoformat(),
        "data": {
            "id": sub,
            "status": "active",
            "customer_id": "ctm_pg",
            "next_billed_at": billed,
            "items": [{"price": {"id": billing.DEFAULT_PRICE_ID}}],
            **data,
        },
    }


def test_billing_tables_issue_and_dedupe_on_postgres(client: TestClient) -> None:
    run = uuid.uuid4().hex[:12]
    sub = f"sub_pg{run}"
    activated = _event(f"evt_pg_{run}_1", "subscription.activated", sub)
    assert _send(client, activated)["duplicate"] is False
    # Same event again: the unique event_id key makes it a no-op, not a second key.
    assert _send(client, activated) == {"ok": True, "duplicate": True}

    listing = client.get("/api/v1/billing/licenses", headers={"X-AgentTaint-Admin": ADMIN})
    mine = [r for r in listing.json()["licenses"] if r["paddle_subscription_id"] == sub]
    assert len(mine) == 1 and mine[0]["status"] == "active"

    with site.engine().connect() as conn:
        events = conn.execute(
            text("select count(*) from agenttaint_billing_events where event_id = :e"),
            {"e": f"evt_pg_{run}_1"},
        ).scalar()
        key = conn.execute(
            text("select key from agenttaint_licenses where paddle_subscription_id = :s"),
            {"s": sub},
        ).scalar()
    assert events == 1
    assert verify_key(str(key)).lid == mine[0]["lid"]

    _send(client, _event(f"evt_pg_{run}_2", "subscription.canceled", sub, status="canceled"))
    refresh = client.post(
        "/api/v1/billing/license/refresh", json={"lid": mine[0]["lid"], "key": key}
    )
    assert refresh.status_code == 410


def test_policy_versions_are_unique_per_name_on_postgres(
    client: TestClient, signing: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(
        "AGENTTAINT_LICENSE_KEY",
        issue_key(sub="ctm_pg", exp=int(time.time()) + 86400, private_key=signing),
    )
    name = f"pg-{uuid.uuid4().hex[:10]}"
    versions = [
        client.post("/api/v1/pro/policies", json={"name": name, "content": POLICY}).json()[
            "version"
        ]
        for _ in range(3)
    ]
    assert versions == [1, 2, 3]
    assert client.post(f"/api/v1/pro/policies/{name}/activate/2").status_code == 200
    body = client.get(f"/api/v1/pro/policies/{name}/versions").json()
    assert body["active_version"] == 2 and len(body["versions"]) == 3
