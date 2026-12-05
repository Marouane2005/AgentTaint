"""Key issuing. Needs the private signing key; used by the license server and tests."""

from __future__ import annotations

import base64
import binascii
import os
import secrets
import time
from collections.abc import Iterable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agenttaint_pro.errors import LicenseError
from agenttaint_pro.features import ALL_FEATURES, PLAN_PRO
from agenttaint_pro.keys import canonical_json, encode_key

SIGNING_KEY_ENV = "AGENTTAINT_LICENSE_SIGNING_KEY"


def private_key_from_base64(value: str) -> Ed25519PrivateKey:
    try:
        raw = base64.b64decode(value.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise LicenseError("signing key is not valid base64") from exc
    if len(raw) != 32:
        raise LicenseError("signing key must be 32 raw bytes")
    return Ed25519PrivateKey.from_private_bytes(raw)


def issue_key(
    *,
    sub: str,
    exp: int,
    lid: str | None = None,
    plan: str = PLAN_PRO,
    seats: int = 1,
    features: Iterable[str] = ALL_FEATURES,
    iat: int | None = None,
    private_key: Ed25519PrivateKey | str | None = None,
) -> str:
    """Sign and return an ATP1 key.

    ``private_key`` is an Ed25519PrivateKey or its raw-32-bytes base64; when omitted it
    is read from AGENTTAINT_LICENSE_SIGNING_KEY.
    """
    if private_key is None:
        env_value = os.environ.get(SIGNING_KEY_ENV, "").strip()
        if not env_value:
            raise LicenseError(f"{SIGNING_KEY_ENV} is not set")
        private_key = env_value
    if isinstance(private_key, str):
        private_key = private_key_from_base64(private_key)
    payload = {
        "lid": lid or f"lic_{secrets.token_hex(8)}",
        "sub": sub,
        "plan": plan,
        "seats": seats,
        "features": sorted(set(features)),
        "iat": int(time.time()) if iat is None else iat,
        "exp": exp,
    }
    return encode_key(payload, private_key.sign(canonical_json(payload)))
