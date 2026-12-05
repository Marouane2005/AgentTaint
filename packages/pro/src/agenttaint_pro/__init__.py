"""AgentTaint Pro: offline-verifiable license keys for the Pro features."""

from agenttaint_pro.errors import (
    BadSignatureError,
    ExpiredKeyError,
    LicenseError,
    MalformedKeyError,
    WrongPlanError,
)
from agenttaint_pro.features import ALL_FEATURES, HISTORY, POLICIES, REPORTS, SUPPORT
from agenttaint_pro.issue import issue_key
from agenttaint_pro.load import has_feature, license_path, load_license, read_key
from agenttaint_pro.verify import License, verify_key

__version__ = "1.0.0"

__all__ = [
    "ALL_FEATURES",
    "HISTORY",
    "POLICIES",
    "REPORTS",
    "SUPPORT",
    "BadSignatureError",
    "ExpiredKeyError",
    "License",
    "LicenseError",
    "MalformedKeyError",
    "WrongPlanError",
    "has_feature",
    "issue_key",
    "license_path",
    "load_license",
    "read_key",
    "verify_key",
]
