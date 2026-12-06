#!/usr/bin/env python3
"""Generate an AgentTaint license keypair and, optionally, issue a test key.

The private key is printed to stdout once. Store it as a secret
(AGENTTAINT_LICENSE_SIGNING_KEY on the license server) and never commit it.

    python3 scripts/license_keygen.py
    python3 scripts/license_keygen.py --issue --email someone@example.com --days 30
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import sys
import time

from agenttaint_pro import ALL_FEATURES, issue_key
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--issue", action="store_true", help="Also issue a key with the new pair")
    parser.add_argument("--email", help="Customer email (stored only as a hash)")
    parser.add_argument("--days", type=int, default=30, help="Key lifetime in days")
    parser.add_argument("--seats", type=int, default=1)
    args = parser.parse_args(argv)

    if args.issue and not args.email:
        parser.error("--issue needs --email")
    if args.days < 1:
        parser.error("--days must be at least 1")

    private = Ed25519PrivateKey.generate()
    private_raw = private.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    public_raw = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )

    print("AGENTTAINT_LICENSE_PUBLIC_KEY=" + _b64(public_raw))
    print("AGENTTAINT_LICENSE_SIGNING_KEY=" + _b64(private_raw))
    print(
        "WARNING: the signing key above is a secret. Store it in your secret manager "
        "and never commit it.",
        file=sys.stderr,
    )

    if args.issue:
        sub = "email:" + hashlib.sha256(args.email.strip().lower().encode()).hexdigest()[:32]
        key = issue_key(
            sub=sub,
            exp=int(time.time()) + args.days * 86400,
            seats=args.seats,
            features=ALL_FEATURES,
            private_key=private,
        )
        print("AGENTTAINT_LICENSE_KEY=" + key)
        print(
            "This key only verifies with the public key printed above "
            "(set AGENTTAINT_LICENSE_PUBLIC_KEY).",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
