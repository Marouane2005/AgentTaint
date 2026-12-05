"""License errors. Every failure to verify a key maps to one of these."""

from __future__ import annotations


class LicenseError(Exception):
    """Base class for all license problems."""

    reason = "invalid"


class MalformedKeyError(LicenseError):
    """The string is not a well-formed ATP1 key."""

    reason = "malformed"


class BadSignatureError(LicenseError):
    """The signature does not match the payload under the configured public key."""

    reason = "bad_signature"


class ExpiredKeyError(LicenseError):
    """The key is past its expiry (or issued in the future beyond clock-skew leeway)."""

    reason = "expired"


class WrongPlanError(LicenseError):
    """The key is valid but is not for a plan this build understands."""

    reason = "wrong_plan"
