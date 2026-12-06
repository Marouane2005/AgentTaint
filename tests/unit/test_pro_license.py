"""License core: key format, verification, issuing and loading. Keys are made per test."""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path

import pytest
from agenttaint_pro import (
    ALL_FEATURES,
    BadSignatureError,
    ExpiredKeyError,
    LicenseError,
    MalformedKeyError,
    WrongPlanError,
    has_feature,
    issue_key,
    license_path,
    load_license,
    verify_key,
)
from agenttaint_pro.keys import b64url_encode, canonical_json, decode_key
from agenttaint_pro.verify import EMBEDDED_PUBLIC_KEY, IAT_LEEWAY_SECONDS
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

NOW = 1_800_000_000


@pytest.fixture
def private() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in (
        "AGENTTAINT_LICENSE_KEY",
        "AGENTTAINT_LICENSE_PUBLIC_KEY",
        "AGENTTAINT_LICENSE_SIGNING_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))


def _b64_public(private: Ed25519PrivateKey) -> str:
    raw = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return base64.b64encode(raw).decode()


def _make(private: Ed25519PrivateKey, **overrides: object) -> str:
    args: dict[str, object] = {
        "sub": "cust_1",
        "exp": int(time.time()) + 10 * 86400,
        "private_key": private,
    }
    args.update(overrides)
    return issue_key(**args)  # type: ignore[arg-type]


def test_valid_key_roundtrip(private: Ed25519PrivateKey) -> None:
    key = _make(private, lid="lic_abc", seats=3, features=["history", "reports"])
    lic = verify_key(key, public_key=private.public_key())
    assert lic.lid == "lic_abc"
    assert lic.sub == "cust_1"
    assert lic.plan == "pro"
    assert lic.seats == 3
    assert lic.features == {"history", "reports"}
    assert lic.has_feature("history") and not lic.has_feature("policies")
    assert lic.days_left() in (9, 10)


def test_key_format_is_canonical(private: Ed25519PrivateKey) -> None:
    key = _make(private, iat=NOW, exp=NOW + 100)
    prefix, payload_b64, sig_b64 = key.split(".")
    assert prefix == "ATP1"
    assert "=" not in key
    payload_bytes, payload, signature = decode_key(key)
    assert payload_bytes == canonical_json(payload)
    assert list(json.loads(payload_bytes)) == sorted(payload)
    assert payload_b64 == b64url_encode(payload_bytes)
    assert len(signature) == 64 and sig_b64


def test_default_features_are_all(private: Ed25519PrivateKey) -> None:
    lic = verify_key(_make(private), public_key=private.public_key())
    assert lic.features == set(ALL_FEATURES)
    assert set(ALL_FEATURES) == {"history", "policies", "reports", "support"}


def test_tampered_payload_rejected(private: Ed25519PrivateKey) -> None:
    key = _make(private, seats=1)
    _, payload, signature = decode_key(key)
    payload["seats"] = 500
    forged = f"ATP1.{b64url_encode(canonical_json(payload))}.{b64url_encode(signature)}"
    with pytest.raises(BadSignatureError):
        verify_key(forged, public_key=private.public_key())


def test_tampered_signature_rejected(private: Ed25519PrivateKey) -> None:
    key = _make(private)
    prefix, payload, sig = key.split(".")
    raw = bytearray(base64.urlsafe_b64decode(sig + "=="))
    raw[0] ^= 0x01
    forged = f"{prefix}.{payload}.{b64url_encode(bytes(raw))}"
    with pytest.raises(BadSignatureError):
        verify_key(forged, public_key=private.public_key())


def test_wrong_public_key_rejected(private: Ed25519PrivateKey) -> None:
    other = Ed25519PrivateKey.generate()
    with pytest.raises(BadSignatureError):
        verify_key(_make(private), public_key=other.public_key())


def test_embedded_key_rejects_throwaway_signatures(private: Ed25519PrivateKey) -> None:
    assert len(base64.b64decode(EMBEDDED_PUBLIC_KEY)) == 32
    with pytest.raises(BadSignatureError):
        verify_key(_make(private))


def test_env_public_key_override(
    private: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTTAINT_LICENSE_PUBLIC_KEY", _b64_public(private))
    assert verify_key(_make(private)).plan == "pro"


def test_bad_env_public_key_is_license_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTTAINT_LICENSE_PUBLIC_KEY", "not base64!!")
    with pytest.raises(LicenseError):
        verify_key("ATP1.e30.e30")


def test_expired_rejected(private: Ed25519PrivateKey) -> None:
    key = _make(private, iat=NOW - 1000, exp=NOW - 1)
    with pytest.raises(ExpiredKeyError):
        verify_key(key, public_key=private.public_key(), now=NOW)


def test_iat_clock_skew_leeway(private: Ed25519PrivateKey) -> None:
    ok = _make(private, iat=NOW + IAT_LEEWAY_SECONDS - 1, exp=NOW + 1000)
    assert verify_key(ok, public_key=private.public_key(), now=NOW).iat > NOW
    future = _make(private, iat=NOW + IAT_LEEWAY_SECONDS + 60, exp=NOW + 1000)
    with pytest.raises(ExpiredKeyError):
        verify_key(future, public_key=private.public_key(), now=NOW)


def test_wrong_plan_rejected(private: Ed25519PrivateKey) -> None:
    with pytest.raises(WrongPlanError):
        verify_key(_make(private, plan="enterprise"), public_key=private.public_key())


def test_unknown_features_are_dropped(private: Ed25519PrivateKey) -> None:
    key = _make(private, features=["history", "teleportation"])
    assert verify_key(key, public_key=private.public_key()).features == {"history"}


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "garbage",
        "ATP1",
        "ATP1.only",
        "ATP1.a.b.c",
        "ATP2.e30.e30",
        "ATP1..",
        "ATP1.e30.",
        "ATP1.!!!.???",
        "ATP1.bm90anNvbg.AAAA",  # payload "notjson"
        "ATP1.WzFd.AAAA",  # payload [1]
        "ATP1.e30=.AAAA",  # padded
    ],
)
def test_malformed_strings(bad: str, private: Ed25519PrivateKey) -> None:
    with pytest.raises(MalformedKeyError):
        verify_key(bad, public_key=private.public_key())


def test_signed_payload_with_missing_field_is_malformed(private: Ed25519PrivateKey) -> None:
    payload = {"lid": "x", "plan": "pro", "seats": 1, "features": [], "iat": 1, "exp": NOW}
    body = canonical_json(payload)
    key = f"ATP1.{b64url_encode(body)}.{b64url_encode(private.sign(body))}"
    with pytest.raises(MalformedKeyError):
        verify_key(key, public_key=private.public_key(), now=0)


def test_all_errors_share_a_base() -> None:
    for exc in (MalformedKeyError, BadSignatureError, ExpiredKeyError, WrongPlanError):
        assert issubclass(exc, LicenseError)


def test_issue_key_from_env_signing_key(
    private: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = private.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    monkeypatch.setenv("AGENTTAINT_LICENSE_SIGNING_KEY", base64.b64encode(raw).decode())
    key = issue_key(sub="cust", exp=int(time.time()) + 3600)
    assert verify_key(key, public_key=private.public_key()).sub == "cust"


def test_issue_key_without_signing_key_fails() -> None:
    with pytest.raises(LicenseError):
        issue_key(sub="cust", exp=int(time.time()) + 3600)


def test_load_license_none_without_key() -> None:
    assert load_license() is None
    assert has_feature("history") is False


def test_load_license_env_then_file(
    private: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTTAINT_LICENSE_PUBLIC_KEY", _b64_public(private))
    path = license_path()
    assert path == Path(str(path.parents[1])) / "agenttaint" / "license.key"
    assert "xdg" in path.parts
    path.parent.mkdir(parents=True)
    path.write_text(_make(private, lid="from_file") + "\n")
    lic = load_license()
    assert lic is not None and lic.lid == "from_file"
    monkeypatch.setenv("AGENTTAINT_LICENSE_KEY", _make(private, lid="from_env"))
    lic = load_license()
    assert lic is not None and lic.lid == "from_env"


def test_has_feature(private: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTTAINT_LICENSE_PUBLIC_KEY", _b64_public(private))
    monkeypatch.setenv("AGENTTAINT_LICENSE_KEY", _make(private, features=["reports"]))
    assert has_feature("reports") is True
    assert has_feature("history") is False


def test_has_feature_false_for_expired_or_invalid(
    private: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTTAINT_LICENSE_PUBLIC_KEY", _b64_public(private))
    monkeypatch.setenv(
        "AGENTTAINT_LICENSE_KEY", _make(private, iat=NOW - 1000, exp=int(time.time()) - 5)
    )
    assert has_feature("history") is False
    with pytest.raises(ExpiredKeyError):
        load_license()
    monkeypatch.setenv("AGENTTAINT_LICENSE_KEY", "junk")
    assert has_feature("history") is False


def test_verify_makes_no_network_calls(
    private: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    import socket

    def _boom(*_a: object, **_k: object) -> None:
        raise AssertionError("network used during verification")

    monkeypatch.setattr(socket, "socket", _boom)
    monkeypatch.setattr(socket, "create_connection", _boom)
    monkeypatch.setenv("AGENTTAINT_LICENSE_PUBLIC_KEY", _b64_public(private))
    monkeypatch.setenv("AGENTTAINT_LICENSE_KEY", _make(private))
    assert load_license() is not None
