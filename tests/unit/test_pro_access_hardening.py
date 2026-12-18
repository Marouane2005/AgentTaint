"""Signed, fail-closed Pro access (agenttaint_api.entitlement and its enforcement points)."""

from __future__ import annotations

import base64
import hashlib
import importlib
import json
import sys
import textwrap
import time
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from agenttaint_api import entitlement as ent
from agenttaint_api import plugins
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import APIRouter
from fastapi.testclient import TestClient
from starlette.applications import Starlette

NOW = 1_800_000_000.0
SECRET = "s" * 40
PRIVATE = Ed25519PrivateKey.generate()
PUBLIC_RAW = PRIVATE.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
)
PUBLIC_B64 = base64.urlsafe_b64encode(PUBLIC_RAW).rstrip(b"=").decode()
PUBLIC_PEM = (
    PRIVATE.public_key()
    .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    .decode()
)


def claims(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "v": 1,
        "iss": "agenttaint",
        "sub": "customer-1",
        "jti": "license-0001",
        "tier": "pro",
        "plan": "pro-annual",
        "features": ["reports", "history"],
        "iat": NOW - 100,
        "exp": NOW + 86400 * 30,
    }
    base.update(overrides)
    return {k: v for k, v in base.items() if v is not None}


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def ed_token(**overrides: Any) -> str:
    return ent.sign_pro_license_ed25519(claims(**overrides), PRIVATE)


def hmac_token(**overrides: Any) -> str:
    return ent.sign_pro_license_hmac(claims(**overrides), SECRET)


def verify(token: str, **kwargs: Any) -> ent.EntitlementStatus:
    kwargs.setdefault("now", NOW)
    kwargs.setdefault("public_key", PUBLIC_B64)
    kwargs.setdefault("signing_secret", SECRET)
    return ent.verify_pro_license(token, **kwargs)


def raw_ed_token(payload: bytes, signature: bytes | None = None) -> str:
    sig = PRIVATE.sign(payload) if signature is None else signature
    return f"ATP1.{b64(payload)}.{b64(sig)}"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        ent.LICENSE_ENV,
        ent.LICENSE_FILE_ENV,
        ent.PUBLIC_KEY_ENV,
        ent.SIGNING_SECRET_ENV,
        ent.REVOKED_JTIS_ENV,
        ent.REVOCATION_FILE_ENV,
        plugins.PLUGINS_ENV,
        "AGENTTAINT_API_AUTH",
        "AGENTTAINT_DASHBOARD_TOKEN",
    ):
        monkeypatch.delenv(name, raising=False)


# --- valid tokens -------------------------------------------------------------------


def test_valid_ed25519_token() -> None:
    status = verify(ed_token())
    assert status.active and status.reason == "ok" and status.edition == "pro"
    assert status.tier == "pro" and status.plan == "pro-annual"
    assert status.features == ("history", "reports")
    assert status.days_left == 30 and status.subject == "customer-1"
    assert status.has_feature("reports") and not status.has_feature("other")


@pytest.mark.parametrize("key", [PUBLIC_B64, PUBLIC_RAW.hex(), PUBLIC_PEM])
def test_public_key_formats(key: str) -> None:
    assert verify(ed_token(), public_key=key).active


def test_valid_hmac_token_and_enterprise_tier() -> None:
    assert verify(hmac_token()).active
    assert verify(hmac_token(tier="enterprise")).tier == "enterprise"


def test_optional_nbf_in_the_past_is_accepted() -> None:
    assert verify(ed_token(nbf=NOW - 5)).active


def test_public_dict_never_leaks_secrets() -> None:
    token = ed_token()
    public = verify(token).to_public_dict()
    blob = json.dumps(public)
    assert token not in blob and PUBLIC_B64 not in blob and SECRET not in blob
    assert "customer-1" not in blob and "license-0001" not in blob
    assert public["active"] is True and public["features"] == ["history", "reports"]
    inactive = verify("").to_public_dict()
    assert inactive["active"] is False and inactive["edition"] == "free"
    assert inactive["features"] == [] and inactive["days_left"] == 0


# --- malformed and forged tokens ----------------------------------------------------


@pytest.mark.parametrize("token", ["", " ", "ATP1", "ATP1..", "a.b", "a.b.c.d", "nope.AA.AA"])
def test_missing_empty_and_malformed_tokens(token: str) -> None:
    assert not verify(token).active


def test_unsigned_and_alg_none_tokens() -> None:
    payload = b64(ent._canonical(claims()))
    assert not verify(f"ATP1.{payload}.").active
    assert not verify(f"ATP1.{payload}").active
    assert not verify(f"none.{payload}.").active
    assert not verify(f"ATP1.{payload}.{b64(b'x' * 64)}").active
    header = b64(b'{"alg":"none"}')
    assert not verify(f"{header}.{payload}.").active


def test_bit_flipped_payload_and_signature() -> None:
    prefix, payload, signature = ed_token().split(".")
    raw = bytearray(base64.urlsafe_b64decode(payload + "=="))
    raw[10] ^= 1
    assert not verify(f"{prefix}.{b64(bytes(raw))}.{signature}").active
    sig = bytearray(base64.urlsafe_b64decode(signature + "=="))
    sig[0] ^= 1
    assert verify(f"{prefix}.{payload}.{b64(bytes(sig))}").reason == "bad_signature"
    prefix, payload, signature = hmac_token().split(".")
    sig = bytearray(base64.urlsafe_b64decode(signature + "="))
    sig[0] ^= 1
    assert verify(f"{prefix}.{payload}.{b64(bytes(sig))}").reason == "bad_signature"


def test_wrong_key_and_wrong_secret() -> None:
    other = (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    assert verify(ed_token(), public_key=b64(other)).reason == "bad_signature"
    assert verify(hmac_token(), signing_secret="t" * 40).reason == "bad_signature"


def test_missing_or_invalid_keys_fail_closed() -> None:
    assert verify(ed_token(), public_key="").reason == "public_key_missing"
    assert verify(ed_token(), public_key="not a key").reason == "invalid_public_key"
    assert verify(ed_token(), public_key=b64(b"short")).reason == "invalid_public_key"
    assert verify(hmac_token(), signing_secret=None).reason == "signing_secret_missing"


def test_short_hmac_secret_fails_closed() -> None:
    short = "x" * 31
    token = f"ATP1H.{b64(ent._canonical(claims()))}.{b64(b'0' * 32)}"
    assert verify(token, signing_secret=short).reason == "signing_secret_too_short"
    with pytest.raises(ent._Reject):
        ent.sign_pro_license_hmac(claims(), short)


def test_no_algorithm_confusion() -> None:
    # An HMAC token must not verify with only an Ed25519 key configured, and vice versa.
    assert not verify(hmac_token(), signing_secret=None, public_key=PUBLIC_B64).active
    assert not verify(ed_token(), signing_secret=SECRET, public_key="").active
    # HMAC computed with the public key as the secret, presented as an Ed25519 token.
    payload = ent._canonical(claims())
    import hmac as hmac_mod

    forged = hmac_mod.new(PUBLIC_B64.encode().ljust(32, b"0"), payload, hashlib.sha256).digest()
    assert not verify(f"ATP1.{b64(payload)}.{b64(forged)}").active
    # An Ed25519 signature presented under the HMAC prefix.
    assert not verify(f"ATP1H.{b64(payload)}.{b64(PRIVATE.sign(payload))}").active


def test_padded_and_non_canonical_base64_are_rejected() -> None:
    prefix, payload, signature = ed_token().split(".")
    padded = payload + "=" * (-len(payload) % 4)
    if padded != payload:
        assert not verify(f"{prefix}.{padded}.{signature}").active
    assert not verify(f"{prefix}.{payload}.{signature}=").active
    assert not verify(f"{prefix}.{payload}+.{signature}").active
    # Non-canonical: set the unused trailing bits of the last character.
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    last = signature[-1]
    for candidate in alphabet:
        if candidate != last:
            variant = signature[:-1] + candidate
            if base64.urlsafe_b64decode(variant + "==") == base64.urlsafe_b64decode(
                signature + "=="
            ):
                assert not verify(f"{prefix}.{payload}.{variant}").active
                break


def test_duplicate_json_keys_are_rejected() -> None:
    body = ent._canonical(claims()).decode()
    dup = body[:-1] + ',"tier":"pro"}'
    assert verify(raw_ed_token(dup.encode())).reason == "malformed_payload"


def test_non_canonical_payload_is_rejected() -> None:
    pretty = json.dumps(claims(), indent=2).encode()
    assert verify(raw_ed_token(pretty)).reason == "non_canonical_payload"
    spaced = json.dumps(claims(), sort_keys=True).encode()
    assert verify(raw_ed_token(spaced)).reason == "non_canonical_payload"
    escaped = ent._canonical(claims()).replace(b"customer-1", b"customer\\u002d1")
    assert verify(raw_ed_token(escaped)).reason == "non_canonical_payload"
    reordered = json.dumps(dict(reversed(list(claims().items()))), separators=(",", ":"))
    assert verify(raw_ed_token(reordered.encode())).reason == "non_canonical_payload"


@pytest.mark.parametrize("payload", [b"\xff\xfe", b"[]", b'"x"', b"1", b"null", b"{", b"NaN"])
def test_non_utf8_non_object_and_garbage_json(payload: bytes) -> None:
    assert not verify(raw_ed_token(payload)).active


def test_oversized_token_is_rejected() -> None:
    assert verify(ed_token(sub="x" * 256)).active  # large but legal, still under the cap
    assert not verify("ATP1." + "A" * 9000 + ".AA").active
    assert verify("A" * (ent.MAX_TOKEN_LENGTH + 1)).reason == "malformed_token"


# --- claims -------------------------------------------------------------------------


def test_unknown_and_missing_claims() -> None:
    assert verify(ed_token(admin=True)).reason == "unknown_claim"
    assert verify(ed_token(alg="none")).reason == "unknown_claim"
    for name in ("v", "iss", "sub", "jti", "tier", "plan", "features", "iat", "exp"):
        token = ent.sign_pro_license_ed25519(
            {k: v for k, v in claims().items() if k != name}, PRIVATE
        )
        assert verify(token).reason == "missing_claim", name


def test_expiry_and_clock_skew_boundaries() -> None:
    exp = NOW - 1000
    assert verify(ed_token(iat=exp - 100, exp=exp)).reason == "expired"
    # now - 60 >= exp is expired; one second earlier is still accepted.
    assert verify(ed_token(exp=NOW - 60)).reason == "expired"
    assert verify(ed_token(exp=NOW - 59)).active
    assert verify(ed_token(iat=NOW + 60, exp=NOW + 1000)).active
    assert verify(ed_token(iat=NOW + 61, exp=NOW + 1000)).reason == "issued_in_future"
    assert verify(ed_token(nbf=NOW + 60)).active
    assert verify(ed_token(nbf=NOW + 61)).reason == "not_yet_valid"


def test_exp_must_exist_and_follow_iat() -> None:
    assert verify(ed_token(exp=None)).reason == "missing_claim"
    assert verify(ed_token(iat=NOW, exp=NOW)).reason == "invalid_claim"
    assert verify(ed_token(iat=NOW, exp=NOW - 1)).reason == "invalid_claim"


@pytest.mark.parametrize("tier", ["free", "community", "trial", "", "Pro", "PRO", 1, None])
def test_wrong_tier(tier: Any) -> None:
    token = ent.sign_pro_license_ed25519(claims(tier=tier), PRIVATE)
    assert not verify(token).active


def test_wrong_issuer_and_version() -> None:
    assert verify(ed_token(iss="someone-else")).reason == "wrong_issuer"
    assert verify(ed_token(v=2)).reason == "unsupported_version"
    assert verify(ed_token(v=True)).reason == "unsupported_version"
    assert verify(ed_token(v=1.0)).reason == "unsupported_version"


@pytest.mark.parametrize(
    "overrides",
    [
        {"sub": ""},
        {"sub": "x" * 257},
        {"sub": 5},
        {"jti": "short"},
        {"jti": "has space 123"},
        {"plan": "Bad Plan"},
        {"plan": ""},
        {"features": []},
        {"features": "reports"},
        {"features": ["reports", "reports"]},
        {"features": ["Reports"]},
        {"features": [1]},
        {"iat": True},
        {"exp": True},
        {"exp": "tomorrow"},
        {"nbf": False},
        {"exp": float("inf")},
    ],
)
def test_invalid_claim_values(overrides: dict[str, Any]) -> None:
    token = ent.sign_pro_license_ed25519(claims(**overrides), PRIVATE)
    assert not verify(token).active


# --- revocation and environment loading ---------------------------------------------


def test_revocation_by_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ent.REVOKED_JTIS_ENV, "other-id-0001, license-0001\nthird-id-0002")
    assert verify(ed_token()).reason == "revoked"
    monkeypatch.setenv(ent.REVOKED_JTIS_ENV, "unrelated-0001")
    assert verify(ed_token()).active


def test_revocation_by_file_lines_and_json(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = tmp_path / "revoked.txt"
    monkeypatch.setenv(ent.REVOCATION_FILE_ENV, str(path))
    path.write_text("# comment\n\nlicense-0001\n")
    assert verify(ed_token()).reason == "revoked"
    path.write_text('["license-0001", "other-0002"]')
    assert verify(ed_token()).reason == "revoked"
    path.write_text("# nothing revoked\nother-0002\n")
    assert verify(ed_token()).active


@pytest.mark.parametrize("content", ["[1, 2]", '["a",', '[{"a": 1}]', "\xff"])
def test_corrupted_revocation_file_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, content: str
) -> None:
    path = tmp_path / "revoked.json"
    path.write_bytes(content.encode("latin-1"))
    monkeypatch.setenv(ent.REVOCATION_FILE_ENV, str(path))
    assert verify(ed_token()).reason == "revocation_store_error"


def test_missing_revocation_file_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(ent.REVOCATION_FILE_ENV, str(tmp_path / "absent"))
    assert verify(ed_token()).reason == "revocation_store_error"


def test_current_entitlement_reads_license_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    now = time.time()
    monkeypatch.setenv(ent.PUBLIC_KEY_ENV, PUBLIC_B64)
    assert ent.current_entitlement().reason == "free_edition"
    token = ed_token(iat=now - 10, exp=now + 1000)
    monkeypatch.setenv(ent.LICENSE_ENV, token)
    assert ent.current_entitlement().active


def test_license_file_and_unreadable_license_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    now = time.time()
    monkeypatch.setenv(ent.PUBLIC_KEY_ENV, PUBLIC_B64)
    path = tmp_path / "license.txt"
    path.write_text(ed_token(iat=now - 10, exp=now + 1000) + "\n")
    monkeypatch.setenv(ent.LICENSE_FILE_ENV, str(path))
    assert ent.current_entitlement().active
    monkeypatch.setenv(ent.LICENSE_FILE_ENV, str(tmp_path / "missing.txt"))
    assert ent.current_entitlement().reason == "license_file_error"
    monkeypatch.setenv(ent.LICENSE_FILE_ENV, str(tmp_path))  # a directory
    assert ent.current_entitlement().reason == "license_file_error"
    path.write_text("")
    monkeypatch.setenv(ent.LICENSE_FILE_ENV, str(path))
    assert not ent.current_entitlement().active


@pytest.mark.parametrize(
    "name",
    [
        "AGENTTAINT_PRO",
        "AGENTTAINT_EDITION",
        "AGENTTAINT_SKIP_LICENSE",
        "DEBUG",
        "AGENTTAINT_PLUGINS",
    ],
)
def test_boolean_and_dev_env_vars_cannot_unlock(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    for value in ("1", "true", "pro", "enterprise", "yes"):
        monkeypatch.setenv(name, value)
        assert not ent.current_entitlement().active


# --- HTTP enforcement ---------------------------------------------------------------

PRO_PLUGIN = """
from fastapi import APIRouter

router = APIRouter()


@router.get("/api/v1/pro/ping")
def ping():
    return {"pong": True}


class Plugin:
    PLUGIN_API_VERSION = 1

    def register(self, ctx):
        ctx.add_router(router)
        ctx.add_feature("reports")
        ctx.add_feature("history")
"""


def _app_with_pro_route() -> Any:
    from agenttaint_api import app as appmod

    if not any(getattr(r, "path", "") == "/api/v1/pro/ping" for r in appmod.app.routes):
        router = APIRouter()

        @router.get("/api/v1/pro/ping")
        def ping() -> dict[str, bool]:
            return {"pong": True}

        appmod.app.router.routes.insert(0, router.routes[0])
    return appmod


def _drop_pro_route(appmod: Any) -> None:
    appmod.app.router.routes[:] = [
        r for r in appmod.app.router.routes if getattr(r, "path", "") != "/api/v1/pro/ping"
    ]


def _setup_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("AGENTTAINT_API_AUTH", "off")
    monkeypatch.setenv("AGENTTAINT_SITE_DB_URL", f"sqlite+pysqlite:///{tmp_path / 'site.db'}")
    monkeypatch.setenv(ent.PUBLIC_KEY_ENV, PUBLIC_B64)


@pytest.fixture()
def licensed_client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[TestClient]:
    from agenttaint_api import site, state

    appmod = _app_with_pro_route()
    _setup_env(monkeypatch, tmp_path)
    site.reset_engine_for_tests()
    appmod.LIMITER.reset()
    state.reset_state_for_tests()
    try:
        with TestClient(appmod.app) as client:
            yield client
    finally:
        _drop_pro_route(appmod)
        site.reset_engine_for_tests()
        appmod.LIMITER.reset()
        state.reset_state_for_tests()


@pytest.fixture()
def free_client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[TestClient]:
    """The free edition: no Pro plugin loaded and no Pro route mounted."""
    from agenttaint_api import app as appmod
    from agenttaint_api import site, state

    _drop_pro_route(appmod)
    monkeypatch.setattr(appmod.PLUGINS, "loaded", [])
    _setup_env(monkeypatch, tmp_path)
    site.reset_engine_for_tests()
    appmod.LIMITER.reset()
    state.reset_state_for_tests()
    try:
        with TestClient(appmod.app) as client:
            yield client
    finally:
        site.reset_engine_for_tests()
        appmod.LIMITER.reset()
        state.reset_state_for_tests()


@pytest.fixture()
def plugin_client(free_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """A Pro plugin is loaded (no route needed): the whole Pro surface is gated."""
    from agenttaint_api import app as appmod

    fake = SimpleNamespace(plugin_id="pro")
    monkeypatch.setattr(appmod.PLUGINS, "loaded", [fake])
    yield free_client


PRO_PATHS = ("/api/v1/pro", "/api/v1/pro/reports", "/pro", "/pro/", "/pro/x")


def test_free_edition_pro_paths_are_404(free_client: TestClient) -> None:
    for path in PRO_PATHS:
        assert free_client.get(path).status_code == 404, path


def test_free_edition_spoofed_headers_and_env_still_404(
    free_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    headers = {
        "X-AgentTaint-Pro": "1",
        "X-AgentTaint-License": "ATP1.e30.e30",
        "X-AgentTaint-Tier": "pro",
        "X-AgentTaint-Edition": "pro",
    }
    for name in ("AGENTTAINT_PRO", "AGENTTAINT_EDITION", "AGENTTAINT_SKIP_LICENSE", "DEBUG"):
        monkeypatch.setenv(name, "pro")
    for path in PRO_PATHS:
        assert free_client.get(path, headers=headers).status_code == 404, path
    assert free_client.get("/api/v1/pro/reports?license=1&pro=1").status_code == 404
    assert free_client.get("/api/v1/capabilities", headers=headers).json()["edition"] == "free"


def test_loaded_plugin_without_license_is_403_on_api_and_ui(plugin_client: TestClient) -> None:
    for path in PRO_PATHS:
        response = plugin_client.get(path)
        assert response.status_code == 403, path
        assert response.json()["detail"] == "AgentTaint Pro license required"


def test_loaded_plugin_license_expiry_revocation_and_removal_return_403(
    plugin_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_time = time.time
    start = real_time()

    def denied(reason: str) -> None:
        for path in ("/api/v1/pro/reports", "/pro/", "/pro/x"):
            response = plugin_client.get(path)
            assert response.status_code == 403, path
            assert response.json()["reason"] == reason, path

    # Expiry mid-run.
    _license_now(monkeypatch, iat=start - 10, exp=start + 120)
    assert plugin_client.get("/api/v1/pro/reports").status_code != 403
    monkeypatch.setattr(ent.time, "time", lambda: start + 400)
    denied("expired")
    monkeypatch.setattr(ent.time, "time", real_time)

    # Revocation mid-run.
    _license_now(monkeypatch)
    assert plugin_client.get("/api/v1/pro/reports").status_code != 403
    monkeypatch.setenv(ent.REVOKED_JTIS_ENV, "license-0001")
    denied("revoked")
    monkeypatch.delenv(ent.REVOKED_JTIS_ENV)

    # Removal mid-run.
    _license_now(monkeypatch)
    assert plugin_client.get("/api/v1/pro/reports").status_code != 403
    monkeypatch.delenv(ent.LICENSE_ENV)
    for path in ("/api/v1/pro/reports", "/pro/"):
        assert plugin_client.get(path).status_code == 403, path


def _license_now(monkeypatch: pytest.MonkeyPatch, **overrides: Any) -> str:
    now = time.time()
    values = {"iat": now - 10, "exp": now + 3600, **overrides}
    token = ed_token(**values)
    monkeypatch.setenv(ent.LICENSE_ENV, token)
    return token


def test_pro_route_denied_without_license(licensed_client: TestClient) -> None:
    for path in ("/api/v1/pro/ping", "/api/v1/pro", "/pro", "/pro/", "/pro/x"):
        response = licensed_client.get(path)
        assert response.status_code == 403, path
        assert response.json() == {
            "detail": "AgentTaint Pro license required",
            "reason": "free_edition",
        }


def test_pro_route_allowed_with_valid_license(
    licensed_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _license_now(monkeypatch)
    assert licensed_client.get("/api/v1/pro/ping").json() == {"pong": True}
    body = licensed_client.get("/api/v1/license").json()
    assert body["active"] is True and body["edition"] == "pro" and body["plan"] == "pro-annual"


def test_spoofed_headers_cannot_unlock(licensed_client: TestClient) -> None:
    headers = {
        "X-AgentTaint-Pro": "1",
        "X-AgentTaint-License": "ATP1.e30.e30",
        "X-AgentTaint-Tier": "pro",
        "X-AgentTaint-Edition": "pro",
    }
    assert licensed_client.get("/api/v1/pro/ping", headers=headers).status_code == 403
    assert licensed_client.get("/api/v1/pro/ping?license=1&pro=1").status_code == 403
    assert licensed_client.get("/api/v1/capabilities", headers=headers).json()["edition"] == "free"
    assert licensed_client.get("/api/v1/license", headers=headers).json()["active"] is False


def test_spoofed_env_vars_cannot_unlock(
    licensed_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("AGENTTAINT_PRO", "AGENTTAINT_EDITION", "AGENTTAINT_SKIP_LICENSE", "DEBUG"):
        monkeypatch.setenv(name, "pro")
    assert licensed_client.get("/api/v1/pro/ping").status_code == 403


def test_forged_and_revoked_licenses_denied_over_http(
    licensed_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ent.LICENSE_ENV, "ATP1.e30.e30")
    response = licensed_client.get("/api/v1/pro/ping")
    assert response.status_code == 403 and response.json()["reason"] != "ok"
    _license_now(monkeypatch)
    assert licensed_client.get("/api/v1/pro/ping").status_code == 200
    monkeypatch.setenv(ent.REVOKED_JTIS_ENV, "license-0001")
    assert licensed_client.get("/api/v1/pro/ping").json()["reason"] == "revoked"


def test_live_expiry_mid_run(licensed_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    real_time = time.time
    start = real_time()
    _license_now(monkeypatch, iat=start - 10, exp=start + 120)
    assert licensed_client.get("/api/v1/pro/ping").status_code == 200
    # Move the clock past exp plus the skew allowance without restarting anything.
    monkeypatch.setattr(ent.time, "time", lambda: start + 400)
    response = licensed_client.get("/api/v1/pro/ping")
    assert response.status_code == 403 and response.json()["reason"] == "expired"
    caps = licensed_client.get("/api/v1/capabilities").json()
    assert caps["edition"] == "free" and caps["features"] == []


# --- plugin loading -----------------------------------------------------------------


class Site:
    """A fake installed agenttaint-pro, optionally with RECORD hashes."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.sentinel = root / "IMPORTED"

    def install(self, *, hashes: bool = False, source: str = PRO_PLUGIN) -> Path:
        pkg = self.root / "agenttaint_pro"
        pkg.mkdir(parents=True, exist_ok=True)
        init = f"from pathlib import Path\nPath({str(self.sentinel)!r}).write_text('x')\n"
        (pkg / "__init__.py").write_text(init)
        (pkg / "plugin.py").write_text(textwrap.dedent(source))
        info = self.root / "agenttaint_pro-1.0.0.dist-info"
        info.mkdir(exist_ok=True)
        (info / "METADATA").write_text(
            "Metadata-Version: 2.1\nName: agenttaint-pro\nVersion: 1.0.0\n"
        )
        lines = [f"{info.name}/METADATA,,", f"{info.name}/RECORD,,"]
        for name in ("__init__.py", "plugin.py"):
            if hashes:
                digest = b64(hashlib.sha256((pkg / name).read_bytes()).digest())
                lines.append(f"agenttaint_pro/{name},sha256={digest},")
            else:
                lines.append(f"agenttaint_pro/{name},,")
        (info / "RECORD").write_text("\n".join(lines) + "\n")
        return pkg


def _forget() -> None:
    for name in list(sys.modules):
        if name == "agenttaint_pro" or name.startswith("agenttaint_pro."):
            del sys.modules[name]
    importlib.invalidate_caches()


@pytest.fixture()
def pro_site(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Site]:
    root = tmp_path / "site"
    root.mkdir()
    monkeypatch.syspath_prepend(str(root))
    monkeypatch.setenv(ent.PUBLIC_KEY_ENV, PUBLIC_B64)
    _forget()
    yield Site(root)
    _forget()


def test_plugin_refused_without_entitlement_and_never_imported(pro_site: Site) -> None:
    pro_site.install()
    report = plugins.load_plugins(["pro"])
    assert report.loaded == []
    assert report.errors["pro"] == "pro entitlement required: free_edition"
    assert not pro_site.sentinel.exists()
    with pytest.raises(plugins.PluginError, match="pro entitlement required"):
        plugins.verify_plugin("pro")


def test_plugin_refused_with_expired_license(
    pro_site: Site, monkeypatch: pytest.MonkeyPatch
) -> None:
    pro_site.install()
    _license_now(monkeypatch, iat=time.time() - 1000, exp=time.time() - 500)
    report = plugins.load_plugins(["pro"])
    assert "pro entitlement required: expired" in report.errors["pro"]
    assert not pro_site.sentinel.exists()


def test_feature_intersection(pro_site: Site, monkeypatch: pytest.MonkeyPatch) -> None:
    pro_site.install()
    _license_now(monkeypatch, features=["reports"])
    report = plugins.load_plugins(["pro"])
    assert report.errors == {}
    caps = plugins.capabilities(report)
    assert caps["edition"] == "pro" and caps["features"] == ["reports"]


def test_capabilities_inactive_entitlement_is_free(
    pro_site: Site, monkeypatch: pytest.MonkeyPatch
) -> None:
    pro_site.install()
    _license_now(monkeypatch)
    report = plugins.load_plugins(["pro"])
    inactive = ent.EntitlementStatus(active=False, reason="expired")
    caps = plugins.capabilities(report, inactive)
    assert caps["edition"] == "free" and caps["features"] == [] and caps["ui"] is None
    granted = ent.EntitlementStatus(active=True, features=("history",), reason="ok")
    assert plugins.capabilities(report, granted)["features"] == ["history"]


def test_record_hash_match_is_accepted(pro_site: Site, monkeypatch: pytest.MonkeyPatch) -> None:
    pro_site.install(hashes=True)
    _license_now(monkeypatch)
    report = plugins.load_plugins(["pro"])
    assert report.errors == {} and pro_site.sentinel.exists()


def test_record_hash_tamper_is_refused_without_importing(
    pro_site: Site, monkeypatch: pytest.MonkeyPatch
) -> None:
    pkg = pro_site.install(hashes=True)
    (pkg / "plugin.py").write_text((pkg / "plugin.py").read_text() + "\n# tampered\n")
    _license_now(monkeypatch)
    report = plugins.load_plugins(["pro"])
    assert report.loaded == []
    assert "sha256" in report.errors["pro"]
    assert not pro_site.sentinel.exists()
    assert "agenttaint_pro" not in sys.modules


def test_record_hash_tamper_of_init_is_refused(
    pro_site: Site, monkeypatch: pytest.MonkeyPatch
) -> None:
    pkg = pro_site.install(hashes=True)
    (pkg / "__init__.py").write_text("raise SystemExit('owned')\n")
    _license_now(monkeypatch)
    assert "sha256" in plugins.load_plugins(["pro"]).errors["pro"]


# --- router and UI containment ------------------------------------------------------


def _router(path: str) -> APIRouter:
    router = APIRouter()
    router.add_api_route(path, lambda: {}, methods=["GET"])
    return router


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/pro/../health",
        "/api/v1/pro//x",
        "/api/v1/pro/x\\y",
        "/api/v1/pro/%2e%2e/health",
        "/api/v1/pro/%2F",
        "/api/v1/pro/a\x00b",
        "/api/v1/promo",
        "/api/v1/health",
        "/pro/x",
        "api/v1/pro/x",
        "/",
    ],
)
def test_router_path_traversal_and_outside_paths_rejected(path: str) -> None:
    ctx = plugins.PluginContext(plugin_id="pro")
    with pytest.raises(plugins.PluginError):
        ctx.add_router(_router(path))
    assert ctx.routers == []


@pytest.mark.parametrize("path", ["/api/v1/pro", "/api/v1/pro/", "/api/v1/pro/reports/{item}"])
def test_router_paths_under_prefix_are_accepted(path: str) -> None:
    ctx = plugins.PluginContext(plugin_id="pro")
    ctx.add_router(_router(path))
    assert len(ctx.routers) == 1


def test_router_mounts_are_rejected() -> None:
    ctx = plugins.PluginContext(plugin_id="pro")
    router = APIRouter()
    router.mount("/api/v1/pro/sub", Starlette())
    with pytest.raises(plugins.PluginError, match="sub-applications"):
        ctx.add_router(router)
    outside = APIRouter()
    outside.mount("/other", Starlette())
    with pytest.raises(plugins.PluginError):
        ctx.add_router(outside)


def test_ui_symlink_escape_is_rejected(tmp_path: Path) -> None:
    plugin_root = tmp_path / "pkg"
    (plugin_root / "ui").mkdir(parents=True)
    (plugin_root / "ui" / "index.html").write_text("ok")
    host = tmp_path / "host_secrets"
    host.mkdir()
    (host / "index.html").write_text("secret")
    (plugin_root / "escape").symlink_to(host, target_is_directory=True)
    ctx = plugins.PluginContext(plugin_id="pro", allowed_ui_roots=(plugin_root,))
    with pytest.raises(plugins.PluginError, match="outside"):
        ctx.set_ui(plugin_root / "escape")
    with pytest.raises(plugins.PluginError, match="outside"):
        ctx.set_ui(host)
    with pytest.raises(plugins.PluginError, match="outside"):
        ctx.set_ui(plugin_root / ".." / "host_secrets")
    ctx.set_ui(plugin_root / "ui")
    assert ctx.ui_directory == (plugin_root / "ui").resolve()


def test_ui_index_symlink_escape_is_rejected(tmp_path: Path) -> None:
    root = tmp_path / "pkg"
    (root / "ui").mkdir(parents=True)
    outside = tmp_path / "outside.html"
    outside.write_text("secret")
    (root / "ui" / "index.html").symlink_to(outside)
    ctx = plugins.PluginContext(plugin_id="pro", allowed_ui_roots=(root,))
    with pytest.raises(plugins.PluginError, match="escapes"):
        ctx.set_ui(root / "ui")


def test_plugin_ui_outside_distribution_is_refused_on_load(
    pro_site: Site, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = tmp_path / "hostdir"
    host.mkdir()
    (host / "index.html").write_text("secret")
    source = PRO_PLUGIN.replace('ctx.add_feature("history")', f"ctx.set_ui({str(host)!r})")
    pro_site.install(source=source)
    _license_now(monkeypatch)
    report = plugins.load_plugins(["pro"])
    assert report.loaded == [] and "outside" in report.errors["pro"]


def test_plugin_ui_inside_distribution_is_accepted(
    pro_site: Site, monkeypatch: pytest.MonkeyPatch
) -> None:
    pkg_ui = pro_site.root / "agenttaint_pro" / "ui"
    pkg_ui.mkdir(parents=True)
    (pkg_ui / "index.html").write_text("<h1>pro</h1>")
    source = PRO_PLUGIN.replace(
        'ctx.add_feature("history")',
        "import pathlib; ctx.set_ui(pathlib.Path(__file__).parent / 'ui')",
    )
    pro_site.install(source=source)
    _license_now(monkeypatch)
    report = plugins.load_plugins(["pro"])
    assert report.errors == {}
    assert report.loaded[0].context.ui_directory == pkg_ui.resolve()


# --- API auth fail-closed -----------------------------------------------------------


@pytest.mark.parametrize("value", ["requird", "on", "true", "OFFF", "none", "0"])
def test_unknown_auth_mode_fails_closed(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    from agenttaint_api import app as appmod

    monkeypatch.setenv("AGENTTAINT_API_AUTH", value)
    assert appmod._auth_mode() == "required"


@pytest.mark.parametrize(
    ("value", "expected"),
    [("off", "off"), ("MUTATIONS", "mutations"), (" required ", "required"), ("", "off")],
)
def test_known_auth_modes_are_unchanged(
    monkeypatch: pytest.MonkeyPatch, value: str, expected: str
) -> None:
    from agenttaint_api import app as appmod

    monkeypatch.setenv("AGENTTAINT_API_AUTH", value)
    assert appmod._auth_mode() == expected


def test_mutations_mode_without_token_returns_503(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from agenttaint_api import app as appmod
    from agenttaint_api import site, state

    monkeypatch.setenv("AGENTTAINT_API_AUTH", "mutations")
    monkeypatch.setenv("AGENTTAINT_SITE_DB_URL", f"sqlite+pysqlite:///{tmp_path / 'site.db'}")
    for name in ("AGENTTAINT_DATABASE_URL", "AGENTTAINT_DEMO_MODE"):
        monkeypatch.delenv(name, raising=False)
    site.reset_engine_for_tests()
    state.reset_state_for_tests()
    try:
        with TestClient(appmod.app) as client:
            response = client.post("/api/v1/demo/seed")
            assert response.status_code == 503
            assert "AGENTTAINT_DASHBOARD_TOKEN" in response.json()["detail"]
            assert client.get("/api/v1/health").status_code == 200
        with pytest.raises(Exception) as caught:
            appmod._require_local_token(None)
        assert getattr(caught.value, "status_code", None) == 503
    finally:
        site.reset_engine_for_tests()
        state.reset_state_for_tests()


def test_require_local_token_helper_unchanged_when_token_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agenttaint_api import app as appmod
    from fastapi import HTTPException

    monkeypatch.setenv("AGENTTAINT_API_AUTH", "required")
    monkeypatch.setenv("AGENTTAINT_DASHBOARD_TOKEN", "tok")
    appmod._require_local_token("tok")
    with pytest.raises(HTTPException) as caught:
        appmod._require_local_token("bad")
    assert caught.value.status_code == 401


# --- architecture -------------------------------------------------------------------

ENFORCEMENT = [
    "core",
    "provenance",
    "risk",
    "policy",
    "audit",
    "reconstruction",
    "agent_sdk",
    "mcp_proxy",
]


def test_enforcement_packages_do_not_import_entitlement_or_plugins() -> None:
    root = Path(__file__).resolve().parents[2]
    offenders: list[str] = []
    for name in ENFORCEMENT:
        for path in (root / "packages" / name / "src").rglob("*.py"):
            text = path.read_text(encoding="utf-8", errors="replace")
            if any(
                needle in text
                for needle in ("agenttaint_api.entitlement", "agenttaint_api.plugins")
            ):
                offenders.append(str(path.relative_to(root)))
    assert offenders == []


# --- review findings: hardening regressions -----------------------------------------


def test_add_router_rejects_websocket_routes() -> None:
    router = APIRouter()

    @router.websocket("/api/v1/pro/ws")
    async def ws(websocket: Any) -> None:  # pragma: no cover - never served
        await websocket.close()

    ctx = plugins.PluginContext(plugin_id="pro")
    with pytest.raises(plugins.PluginError, match="plain HTTP route"):
        ctx.add_router(router)
    assert ctx.routers == []


def test_add_router_rejects_raw_websocket_route() -> None:
    from starlette.routing import WebSocketRoute

    async def endpoint(websocket: Any) -> None:  # pragma: no cover - never served
        await websocket.close()

    router = APIRouter()
    router.routes.append(WebSocketRoute("/api/v1/pro/raw", endpoint))
    with pytest.raises(plugins.PluginError, match="plain HTTP route"):
        plugins.PluginContext(plugin_id="pro").add_router(router)


def test_add_router_still_accepts_http_routes() -> None:
    ctx = plugins.PluginContext(plugin_id="pro")
    ctx.add_router(_router("/api/v1/pro/ok"))
    assert len(ctx.routers) == 1


@pytest.mark.parametrize("algo", ["md5", "sha1", "sha512", "bogus"])
def test_record_unknown_hash_algorithm_is_refused(
    pro_site: Site, monkeypatch: pytest.MonkeyPatch, algo: str
) -> None:
    pro_site.install()
    record = next(pro_site.root.glob("*.dist-info")) / "RECORD"
    record.write_text(
        record.read_text().replace(
            "agenttaint_pro/plugin.py,,", f"agenttaint_pro/plugin.py,{algo}=AAAA,"
        )
    )
    _license_now(monkeypatch)
    report = plugins.load_plugins(["pro"])
    assert report.loaded == []
    assert "unsupported hash algorithm" in report.errors["pro"]
    assert not pro_site.sentinel.exists()


def test_revocation_file_bom_is_stripped(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = tmp_path / "revoked.txt"
    monkeypatch.setenv(ent.REVOCATION_FILE_ENV, str(path))
    path.write_bytes(b"\xef\xbb\xbflicense-0001\n")
    assert verify(ed_token()).reason == "revoked"
    path.write_bytes(b'\xef\xbb\xbf["license-0001"]')
    assert verify(ed_token()).reason == "revoked"


@pytest.mark.parametrize(
    "content",
    [
        '{"revoked": ["license-0001"]}',
        '{"license-0001"',
        "{",
        '  \n{"a": 1}',
        'other-0002\n["license-0001"]',
        "other-0002\n{broken",
        "not a valid id!",
        "short",
    ],
)
def test_malformed_or_mixed_revocation_formats_fail_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, content: str
) -> None:
    path = tmp_path / "revoked.txt"
    path.write_text(content)
    monkeypatch.setenv(ent.REVOCATION_FILE_ENV, str(path))
    assert verify(ed_token()).reason == "revocation_store_error"


def test_regexes_reject_trailing_newline() -> None:
    assert ent._JTI_RE.fullmatch("license-0001\n") is None
    assert ent._PLAN_RE.fullmatch("pro-annual\n") is None
    assert ent._FEATURE_RE.fullmatch("reports\n") is None
    assert ent._HEX_RE.fullmatch("a" * 64 + "\n") is None
    assert plugins._ID_RE.fullmatch("pro\n") is None
    assert plugins._FEATURE_RE.fullmatch("reports\n") is None
    assert plugins._COMMAND_RE.fullmatch("scan\n") is None


@pytest.mark.parametrize(
    "overrides",
    [{"jti": "license-0001\n"}, {"plan": "pro-annual\n"}, {"features": ["reports\n"]}],
)
def test_trailing_newline_claims_are_rejected(overrides: dict[str, Any]) -> None:
    assert verify(ed_token(**overrides)).reason == "invalid_claim"


def test_trailing_newline_names_are_rejected_by_plugin_context() -> None:
    ctx = plugins.PluginContext(plugin_id="pro")
    with pytest.raises(plugins.PluginError):
        ctx.add_feature("reports\n")
    with pytest.raises(plugins.PluginError):
        ctx.add_cli_command("scan\n", lambda _sub: None)
    with pytest.raises(plugins.PluginError):
        plugins.verify_plugin("pro\n")


def test_oversized_license_file_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(ent.PUBLIC_KEY_ENV, PUBLIC_B64)
    path = tmp_path / "license.txt"
    path.write_text("A" * (ent.MAX_LICENSE_FILE_BYTES + 1))
    monkeypatch.setenv(ent.LICENSE_FILE_ENV, str(path))
    assert ent.current_entitlement().reason == "license_file_error"


def test_license_file_at_size_limit_is_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    path = tmp_path / "license.txt"
    path.write_text("A" * ent.MAX_LICENSE_FILE_BYTES)
    monkeypatch.setenv(ent.LICENSE_FILE_ENV, str(path))
    # Within the cap the content is read and then rejected as a malformed token.
    assert ent.current_entitlement().reason == "malformed_token"


def test_oversized_revocation_file_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    path = tmp_path / "revoked.txt"
    path.write_text("# " + "x" * ent.MAX_REVOCATION_FILE_BYTES)
    monkeypatch.setenv(ent.REVOCATION_FILE_ENV, str(path))
    assert verify(ed_token()).reason == "revocation_store_error"
