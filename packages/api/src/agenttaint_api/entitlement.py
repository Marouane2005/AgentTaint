"""Cryptographic, fail-closed verification of AgentTaint Pro licenses.

A license is a signed token with exactly three dot-separated segments:

* ``ATP1.<payload>.<signature>``: Ed25519 over the raw payload bytes, checked against
  ``AGENTTAINT_PRO_PUBLIC_KEY`` (raw 32-byte key as base64url or hex, or a PEM public key).
* ``ATP1H.<payload>.<signature>``: HMAC-SHA256 over the raw payload bytes, checked against
  ``AGENTTAINT_PRO_SIGNING_SECRET`` (at least 32 bytes).

Each format uses only its own key. There is no negotiation, no ``alg`` field, no unsigned
form and no fallback from one scheme to the other. Payloads are canonical JSON objects
with a strict claim schema. Anything that is not provably valid yields an inactive status.

The license comes only from ``AGENTTAINT_PRO_LICENSE`` or ``AGENTTAINT_PRO_LICENSE_FILE``.
HTTP requests and boolean or development switches are never consulted.

Enforcement packages never import this module; a test checks that.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import os
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

LICENSE_ENV = "AGENTTAINT_PRO_LICENSE"
LICENSE_FILE_ENV = "AGENTTAINT_PRO_LICENSE_FILE"
PUBLIC_KEY_ENV = "AGENTTAINT_PRO_PUBLIC_KEY"
SIGNING_SECRET_ENV = "AGENTTAINT_PRO_SIGNING_SECRET"
REVOKED_JTIS_ENV = "AGENTTAINT_PRO_REVOKED_JTIS"
REVOCATION_FILE_ENV = "AGENTTAINT_PRO_REVOCATION_FILE"

ED25519_PREFIX = "ATP1"
HMAC_PREFIX = "ATP1H"
MAX_TOKEN_LENGTH = 8192
MAX_LICENSE_FILE_BYTES = 16 * 1024
MAX_REVOCATION_FILE_BYTES = 1024 * 1024
CLOCK_SKEW_SECONDS = 60
MIN_SECRET_BYTES = 32
ISSUER = "agenttaint"
TIERS = frozenset({"pro", "enterprise"})

_B64_RE = re.compile(r"[A-Za-z0-9_-]+")
_HEX_RE = re.compile(r"[0-9a-fA-F]{64}")
_JTI_RE = re.compile(r"[A-Za-z0-9_.:-]{8,128}")
_PLAN_RE = re.compile(r"[a-z0-9_.-]{1,64}")
_FEATURE_RE = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_CLAIMS = frozenset({"v", "iss", "sub", "jti", "tier", "plan", "features", "iat", "nbf", "exp"})
_REQUIRED_CLAIMS = _CLAIMS - {"nbf"}


class _Reject(Exception):
    """Internal: carries the machine-readable reason a license was refused."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class EntitlementStatus:
    active: bool
    edition: str = "free"
    tier: str | None = None
    plan: str | None = None
    subject: str | None = None
    jti: str | None = None
    features: tuple[str, ...] = ()
    expires_at: float | None = None
    days_left: int = 0
    reason: str = "free_edition"

    def has_feature(self, name: str) -> bool:
        return self.active and name in self.features

    def to_public_dict(self) -> dict[str, Any]:
        """Safe to return from an API: no token, key, subject or token id."""
        expires = (
            datetime.fromtimestamp(self.expires_at, tz=UTC).isoformat()
            if self.active and self.expires_at is not None
            else None
        )
        return {
            "active": self.active,
            "edition": self.edition if self.active else "free",
            "tier": self.tier if self.active else None,
            "plan": self.plan if self.active else None,
            "features": list(self.features) if self.active else [],
            "expires_at": expires,
            "days_left": self.days_left if self.active else 0,
            "reason": self.reason,
        }


def _inactive(reason: str) -> EntitlementStatus:
    return EntitlementStatus(active=False, reason=reason)


# --- encoding -----------------------------------------------------------------------


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    """Strict base64url: no padding, no stray characters, canonical encoding only."""
    if not segment or not _B64_RE.fullmatch(segment):
        raise _Reject("malformed_token")
    try:
        data = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except (binascii.Error, ValueError) as exc:
        raise _Reject("malformed_token") from exc
    if _b64url_encode(data) != segment:
        raise _Reject("malformed_token")
    return data


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _reject_constant(_name: str) -> Any:
    raise ValueError("non-finite number")


def _parse_payload(raw: bytes) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8")
        data = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise _Reject("malformed_payload") from exc
    if not isinstance(data, dict):
        raise _Reject("malformed_payload")
    try:
        canonical = _canonical(data)
    except (ValueError, TypeError, RecursionError) as exc:
        raise _Reject("malformed_payload") from exc
    if canonical != raw:
        raise _Reject("non_canonical_payload")
    return data


# --- keys ---------------------------------------------------------------------------


def _load_public_key(value: str) -> Ed25519PublicKey:
    value = value.strip()
    try:
        if value.startswith("-----BEGIN PUBLIC KEY-----"):
            key = serialization.load_pem_public_key(value.encode("ascii"))
            if not isinstance(key, Ed25519PublicKey):
                raise _Reject("invalid_public_key")
            return key
        if _HEX_RE.fullmatch(value):
            raw = bytes.fromhex(value)
        else:
            try:
                raw = _b64url_decode(value.rstrip("="))
            except _Reject as exc:
                raise _Reject("invalid_public_key") from exc
        if len(raw) != 32:
            raise _Reject("invalid_public_key")
        return Ed25519PublicKey.from_public_bytes(raw)
    except _Reject:
        raise
    except (ValueError, TypeError, UnicodeEncodeError) as exc:
        raise _Reject("invalid_public_key") from exc


def _secret_bytes(secret: str | bytes | None) -> bytes:
    if secret is None:
        raise _Reject("signing_secret_missing")
    raw = secret if isinstance(secret, bytes) else secret.encode("utf-8")
    if len(raw) < MIN_SECRET_BYTES:
        raise _Reject("signing_secret_too_short")
    return raw


# --- claims -------------------------------------------------------------------------


def _is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value)


def _validate_claims(claims: dict[str, Any], now: float) -> dict[str, Any]:
    if not _REQUIRED_CLAIMS <= claims.keys():
        raise _Reject("missing_claim")
    if claims.keys() - _CLAIMS:
        raise _Reject("unknown_claim")
    version = claims["v"]
    if type(version) is not int or version != 1:
        raise _Reject("unsupported_version")
    if claims["iss"] != ISSUER or type(claims["iss"]) is not str:
        raise _Reject("wrong_issuer")
    sub = claims["sub"]
    if not isinstance(sub, str) or not 1 <= len(sub) <= 256:
        raise _Reject("invalid_claim")
    jti = claims["jti"]
    if not isinstance(jti, str) or not _JTI_RE.fullmatch(jti):
        raise _Reject("invalid_claim")
    tier = claims["tier"]
    if not isinstance(tier, str) or tier not in TIERS:
        raise _Reject("wrong_tier")
    plan = claims["plan"]
    if not isinstance(plan, str) or not _PLAN_RE.fullmatch(plan):
        raise _Reject("invalid_claim")
    features = claims["features"]
    if (
        not isinstance(features, list)
        or not features
        or not all(isinstance(f, str) and _FEATURE_RE.fullmatch(f) for f in features)
        or len(set(features)) != len(features)
    ):
        raise _Reject("invalid_claim")
    for name in ("iat", "exp") + (("nbf",) if "nbf" in claims else ()):
        if not _is_number(claims[name]):
            raise _Reject("invalid_claim")
    iat, exp = claims["iat"], claims["exp"]
    if iat > now + CLOCK_SKEW_SECONDS:
        raise _Reject("issued_in_future")
    if "nbf" in claims and now + CLOCK_SKEW_SECONDS < claims["nbf"]:
        raise _Reject("not_yet_valid")
    if exp <= iat:
        raise _Reject("invalid_claim")
    if now - CLOCK_SKEW_SECONDS >= exp:
        raise _Reject("expired")
    return claims


# --- revocation ---------------------------------------------------------------------


def _read_limited_text(path: str, limit: int, encoding: str) -> str:
    """Read at most ``limit`` bytes; a larger file raises ``ValueError`` (fail closed)."""
    with open(path, "rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"file exceeds {limit} bytes")
    return data.decode(encoding)


def _parse_revocation_text(text: str) -> set[str]:
    stripped = text.strip()
    if stripped.startswith("["):
        data = json.loads(stripped)
        if not isinstance(data, list) or not all(isinstance(i, str) for i in data):
            raise ValueError("revocation list must be an array of strings")
        return {i.strip() for i in data if i.strip()}
    if stripped.startswith("{"):
        raise ValueError("revocation file must be a JSON array or one id per line")
    found: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if not _JTI_RE.fullmatch(line):
            raise ValueError("invalid revocation entry")
        found.add(line)
    return found


def _revoked_ids() -> set[str]:
    revoked = {item for item in re.split(r"[,\s]+", os.environ.get(REVOKED_JTIS_ENV, "")) if item}
    path = os.environ.get(REVOCATION_FILE_ENV, "").strip()
    if not path:
        return revoked
    try:
        text = _read_limited_text(path, MAX_REVOCATION_FILE_BYTES, "utf-8-sig")
        revoked |= _parse_revocation_text(text)
    except (OSError, ValueError) as exc:
        raise _Reject("revocation_store_error") from exc
    return revoked


# --- verification -------------------------------------------------------------------


def _verify(
    token: str,
    now: float,
    public_key: str | None,
    signing_secret: str | bytes | None,
) -> EntitlementStatus:
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_LENGTH:
        raise _Reject("malformed_token")
    parts = token.split(".")
    if len(parts) != 3:
        raise _Reject("malformed_token")
    prefix, payload_segment, signature_segment = parts
    if prefix not in {ED25519_PREFIX, HMAC_PREFIX}:
        raise _Reject("unsupported_format")
    payload = _b64url_decode(payload_segment)
    signature = _b64url_decode(signature_segment)
    if prefix == ED25519_PREFIX:
        if not public_key or not public_key.strip():
            raise _Reject("public_key_missing")
        key = _load_public_key(public_key)
        if len(signature) != 64:
            raise _Reject("bad_signature")
        try:
            key.verify(signature, payload)
        except InvalidSignature as exc:
            raise _Reject("bad_signature") from exc
    else:
        secret = _secret_bytes(signing_secret)
        expected = hmac.new(secret, payload, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, signature):
            raise _Reject("bad_signature")
    claims = _validate_claims(_parse_payload(payload), now)
    if claims["jti"] in _revoked_ids():
        raise _Reject("revoked")
    return EntitlementStatus(
        active=True,
        edition="pro",
        tier=claims["tier"],
        plan=claims["plan"],
        subject=claims["sub"],
        jti=claims["jti"],
        features=tuple(sorted(claims["features"])),
        expires_at=float(claims["exp"]),
        days_left=max(0, int((claims["exp"] - now) // 86400)),
        reason="ok",
    )


def verify_pro_license(
    token: str,
    *,
    now: float | None = None,
    public_key: str | None = None,
    signing_secret: str | bytes | None = None,
) -> EntitlementStatus:
    """Verify ``token``. Keys default to the environment. Never raises; fails closed."""
    moment = time.time() if now is None else now
    if public_key is None:
        public_key = os.environ.get(PUBLIC_KEY_ENV)
    if signing_secret is None:
        signing_secret = os.environ.get(SIGNING_SECRET_ENV)
    try:
        return _verify(token, moment, public_key, signing_secret)
    except _Reject as rejected:
        return _inactive(rejected.reason)
    except Exception:  # noqa: BLE001 - any unexpected failure must deny, never grant
        return _inactive("verification_error")


def current_entitlement(*, now: float | None = None) -> EntitlementStatus:
    """The entitlement the process environment grants right now (evaluated on each call)."""
    token = os.environ.get(LICENSE_ENV, "").strip()
    if not token:
        path = os.environ.get(LICENSE_FILE_ENV, "").strip()
        if not path:
            return _inactive("free_edition")
        try:
            token = _read_limited_text(path, MAX_LICENSE_FILE_BYTES, "utf-8").strip()
        except (OSError, ValueError):
            return _inactive("license_file_error")
        if not token:
            return _inactive("malformed_token")
    return verify_pro_license(token, now=now)


# --- issuing (used by the license service and by tests) -----------------------------


def _sign_payload(claims: dict[str, Any]) -> bytes:
    return _canonical(claims)


def sign_pro_license_ed25519(claims: dict[str, Any], private_key: Ed25519PrivateKey | bytes) -> str:
    key = (
        private_key
        if isinstance(private_key, Ed25519PrivateKey)
        else Ed25519PrivateKey.from_private_bytes(private_key)
    )
    payload = _sign_payload(claims)
    signature = key.sign(payload)
    return f"{ED25519_PREFIX}.{_b64url_encode(payload)}.{_b64url_encode(signature)}"


def sign_pro_license_hmac(claims: dict[str, Any], secret: str | bytes) -> str:
    payload = _sign_payload(claims)
    signature = hmac.new(_secret_bytes(secret), payload, hashlib.sha256).digest()
    return f"{HMAC_PREFIX}.{_b64url_encode(payload)}.{_b64url_encode(signature)}"
