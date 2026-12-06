"""Offline license verification. No network access, ever."""

from __future__ import annotations

import base64
import binascii
import os
import time
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from agenttaint_pro.errors import (
    BadSignatureError,
    ExpiredKeyError,
    LicenseError,
    MalformedKeyError,
    WrongPlanError,
)
from agenttaint_pro.features import ALL_FEATURES, PLAN_PRO
from agenttaint_pro.keys import decode_key

# Production verification key (raw Ed25519, base64). The matching private key is
# held by the license server only.
EMBEDDED_PUBLIC_KEY = "GhQMoyFygztVSB5WYKb1ik/1E43+wEtW2ffaLRtHs88="
PUBLIC_KEY_ENV = "AGENTTAINT_LICENSE_PUBLIC_KEY"
IAT_LEEWAY_SECONDS = 300


@dataclass(frozen=True)
class License:
    lid: str
    sub: str
    plan: str
    seats: int
    features: frozenset[str]
    iat: int
    exp: int

    def days_left(self, now: float | None = None) -> int:
        remaining = self.exp - (time.time() if now is None else now)
        return max(0, int(remaining // 86400))

    def has_feature(self, feature: str) -> bool:
        return feature in self.features


def _decode_raw_key(value: str, label: str) -> bytes:
    try:
        raw = base64.b64decode(value.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise LicenseError(f"{label} is not valid base64") from exc
    if len(raw) != 32:
        raise LicenseError(f"{label} must be 32 raw bytes")
    return raw


def public_key_from_env() -> Ed25519PublicKey:
    override = os.environ.get(PUBLIC_KEY_ENV, "").strip()
    raw = _decode_raw_key(override or EMBEDDED_PUBLIC_KEY, PUBLIC_KEY_ENV)
    return Ed25519PublicKey.from_public_bytes(raw)


def _int_field(payload: dict[str, Any], name: str) -> int:
    value = payload.get(name)
    if isinstance(value, bool) or not isinstance(value, int):
        raise MalformedKeyError(f"license field {name!r} must be an integer")
    return value


def _str_field(payload: dict[str, Any], name: str) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not value:
        raise MalformedKeyError(f"license field {name!r} must be a non-empty string")
    return value


def verify_key(
    key: str,
    *,
    public_key: Ed25519PublicKey | None = None,
    now: float | None = None,
) -> License:
    """Verify ``key`` and return its License, or raise a LicenseError subclass."""
    payload_bytes, payload, signature = decode_key(key)
    pub = public_key or public_key_from_env()
    try:
        pub.verify(signature, payload_bytes)
    except InvalidSignature as exc:
        raise BadSignatureError("license signature does not verify") from exc

    lid = _str_field(payload, "lid")
    sub = _str_field(payload, "sub")
    plan = _str_field(payload, "plan")
    seats = _int_field(payload, "seats")
    iat = _int_field(payload, "iat")
    exp = _int_field(payload, "exp")
    raw_features = payload.get("features")
    if not isinstance(raw_features, list) or not all(isinstance(f, str) for f in raw_features):
        raise MalformedKeyError("license field 'features' must be a list of strings")
    if seats < 1:
        raise MalformedKeyError("license seats must be at least 1")
    if plan != PLAN_PRO:
        raise WrongPlanError(f"license plan {plan!r} is not supported (expected {PLAN_PRO!r})")

    moment = time.time() if now is None else now
    if iat > moment + IAT_LEEWAY_SECONDS:
        raise ExpiredKeyError("license is not valid yet (issued in the future; check the clock)")
    if exp <= moment:
        raise ExpiredKeyError("license has expired")

    # Unknown feature names are kept out so a newer key cannot confuse an older build.
    features = frozenset(f for f in raw_features if f in ALL_FEATURES)
    return License(lid=lid, sub=sub, plan=plan, seats=seats, features=features, iat=iat, exp=exp)
