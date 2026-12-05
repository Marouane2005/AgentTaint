"""Malformed (non-ASCII) tokens are rejected cleanly, never crash the comparison.

``hmac.compare_digest`` raises ``TypeError`` for ``str`` inputs with non-ASCII
characters. Tokens arrive from untrusted places (HTTP headers decoded as latin-1,
tool-call arguments), so every comparison must treat them as simply unequal.
"""

from __future__ import annotations

import pytest
from agenttaint_agent_sdk.confirmation import ConfirmationError, ConfirmationService
from agenttaint_agent_sdk.persistence import DurableConfirmationService
from agenttaint_api.app import app
from agenttaint_core.crypto import constant_time_equals, hmac_sign, hmac_verify
from agenttaint_core.schemas import RiskTier
from fastapi.testclient import TestClient

SECRET = "s" * 40
NON_ASCII = "tokén-☃"


def test_constant_time_equals_handles_non_ascii() -> None:
    assert constant_time_equals("abc", "abc")
    assert not constant_time_equals("abc", "abd")
    assert not constant_time_equals("abc", NON_ASCII)
    assert constant_time_equals(NON_ASCII, NON_ASCII)


def test_hmac_verify_rejects_non_ascii_signature() -> None:
    good = hmac_sign(SECRET, "payload")
    assert hmac_verify(SECRET, "payload", good)
    assert hmac_verify(SECRET, b"payload", good)
    assert not hmac_verify(SECRET, "payload", NON_ASCII)
    assert not hmac_verify(SECRET, "other", good)


@pytest.mark.parametrize(
    "service",
    [
        lambda: ConfirmationService(secret=SECRET),
        lambda: DurableConfirmationService(secret=SECRET),
    ],
    ids=["in-memory", "durable"],
)
def test_confirmation_consume_rejects_non_ascii_token(service) -> None:  # type: ignore[no-untyped-def]
    svc = service()
    args = {"to": "partner@corp.example"}
    rec = svc.request(
        tool="email.send",
        arguments=args,
        agent_id="agent_a",
        risk_tier=RiskTier.HIGH,
        explanation="x",
    )
    svc.approve(rec.confirmation_id)
    with pytest.raises(ConfirmationError, match="invalid approval token"):
        svc.consume(
            confirmation_id=rec.confirmation_id,
            tool="email.send",
            arguments=args,
            agent_id="agent_a",
            approval_token=NON_ASCII,
        )


def _latin1_header(name: str, value: str) -> list[tuple[bytes, bytes]]:
    return [(name.encode(), value.encode("latin-1"))]


def test_dashboard_token_header_non_ascii_is_401(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTTAINT_DASHBOARD_TOKEN", "operator-token-123")
    monkeypatch.delenv("AGENTTAINT_API_AUTH", raising=False)
    client = TestClient(app, raise_server_exceptions=False)
    res = client.get("/api/v1/decisions", headers=_latin1_header("X-AgentTaint-Token", "toké"))
    assert res.status_code == 401


def test_approver_header_non_ascii_is_401(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTTAINT_DASHBOARD_TOKEN", "operator-token-123")
    monkeypatch.setenv("AGENTTAINT_APPROVER_TOKEN", "approver-token-456")
    monkeypatch.delenv("AGENTTAINT_API_AUTH", raising=False)
    client = TestClient(app, raise_server_exceptions=False)
    headers = _latin1_header("X-AgentTaint-Token", "operator-token-123")
    headers += _latin1_header("X-AgentTaint-Approver", "appröver")
    res = client.post("/api/v1/confirmations/does-not-exist/approve", headers=headers)
    assert res.status_code == 401
