"""Local HMAC helpers for envelope and confirmation authenticity.

Uses only the Python standard library. Shared secrets are for cooperating
AgentTaint components — not a substitute for mutual TLS in production.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets


def generate_nonce(nbytes: int = 16) -> str:
    """Return a random hex nonce of ``nbytes`` bytes (``2 * nbytes`` characters)."""
    return secrets.token_hex(nbytes)


def hmac_sign(secret: str, payload: bytes | str) -> str:
    """Return the hex HMAC-SHA256 of ``payload`` under ``secret``."""
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    """Compare two secrets in constant time.

    ``hmac.compare_digest`` raises ``TypeError`` for ``str`` arguments that contain
    non-ASCII characters. Tokens and signatures often come from untrusted input
    (HTTP headers, tool-call arguments), so both sides are UTF-8 encoded first:
    a malformed value is simply unequal instead of an unhandled exception.
    """
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def hmac_verify(secret: str, payload: bytes | str, signature: str) -> bool:
    """True when ``signature`` is the HMAC of ``payload`` under ``secret``."""
    return constant_time_equals(hmac_sign(secret, payload), signature)
