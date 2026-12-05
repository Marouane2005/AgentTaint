"""ATP1 key format: ``ATP1.<base64url(json payload)>.<base64url(signature)>``.

Base64url has no padding. The payload is canonical JSON (sorted keys, no spaces),
and the signature covers the exact payload bytes carried in the key.
"""

from __future__ import annotations

import base64
import binascii
import json
from typing import Any

from agenttaint_pro.errors import MalformedKeyError

PREFIX = "ATP1"


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    if not text or "=" in text:
        raise MalformedKeyError("key segment is empty or padded")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise MalformedKeyError("key segment is not base64url") from exc


def canonical_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "ascii"
    )


def encode_key(payload: dict[str, Any], signature: bytes) -> str:
    return f"{PREFIX}.{b64url_encode(canonical_json(payload))}.{b64url_encode(signature)}"


def decode_key(key: str) -> tuple[bytes, dict[str, Any], bytes]:
    """Split a key into (payload bytes, parsed payload, signature). No verification."""
    if not isinstance(key, str):
        raise MalformedKeyError("license key must be a string")
    parts = key.strip().split(".")
    if len(parts) != 3 or parts[0] != PREFIX:
        raise MalformedKeyError("license key must look like ATP1.<payload>.<signature>")
    payload_bytes = b64url_decode(parts[1])
    signature = b64url_decode(parts[2])
    try:
        payload = json.loads(payload_bytes)
    except (ValueError, UnicodeDecodeError) as exc:
        raise MalformedKeyError("license payload is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise MalformedKeyError("license payload must be a JSON object")
    return payload_bytes, payload, signature
