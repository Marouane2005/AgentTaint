"""Find the license on this machine: env var first, then the key file."""

from __future__ import annotations

import os
from pathlib import Path

from agenttaint_pro.errors import LicenseError
from agenttaint_pro.verify import License, verify_key

KEY_ENV = "AGENTTAINT_LICENSE_KEY"


def license_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME", "").strip()
    root = Path(base) if base else Path.home() / ".config"
    return root / "agenttaint" / "license.key"


def read_key() -> str | None:
    """Return the raw key string from the environment or the key file, if any."""
    env_value = os.environ.get(KEY_ENV, "").strip()
    if env_value:
        return env_value
    path = license_path()
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return text or None


def load_license() -> License | None:
    """Return the verified License, None when no key is present, or raise LicenseError."""
    key = read_key()
    if key is None:
        return None
    return verify_key(key)


def has_feature(feature: str) -> bool:
    """True only for a present, valid, unexpired license that includes ``feature``."""
    try:
        lic = load_license()
    except LicenseError:
        return False
    return lic is not None and lic.has_feature(feature)
