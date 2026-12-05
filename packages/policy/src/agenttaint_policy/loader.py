"""Load policy configuration from YAML."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from agenttaint_core.schemas import RiskTier

from agenttaint_policy.adapter import PolicyAdapter, ProvenanceAwarePolicy, StubPolicyAdapter
from agenttaint_policy.cedar_engine import CedarProvenancePolicy
from agenttaint_policy.trusted_values import AllowlistEntry


def _read_policy_yaml(path: str | Path) -> dict[str, Any]:
    """Parse a policy file; the root must be a mapping (an empty file is ``{}``)."""
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError(f"{path}: policy file root must be a mapping, got {type(raw).__name__}")
    return raw


def _flag(raw: dict[str, Any], key: str, default: bool) -> bool:
    """Read a boolean policy flag strictly.

    ``bool("false")`` is ``True``: a quoted ``"false"`` would silently enable a flag
    such as ``allow_trusted_authority``. Only real YAML booleans are accepted; any
    other value is a configuration error (fail closed on typos).
    """
    value = raw.get(key, default)
    if not isinstance(value, bool):
        raise ValueError(f"policy flag {key!r} must be true or false, got {value!r}")
    return value


def _string_list(raw: dict[str, Any], key: str) -> list[Any]:
    value = raw.get(key) or []
    if not isinstance(value, list):
        raise ValueError(f"{key!r} must be a list, got {type(value).__name__}")
    return value


def load_stub_policy(path: str | Path) -> StubPolicyAdapter:
    raw = _read_policy_yaml(path)
    denylist = {str(x) for x in _string_list(raw, "denylist_tools")}
    blocked = {str(x).strip().lower() for x in _string_list(raw, "blocked_recipients")}
    return StubPolicyAdapter(
        denylist_tools=denylist,
        blocked_recipients=blocked,
        allow_by_default=_flag(raw, "allow_by_default", True),
        confirm_high_risk=_flag(raw, "confirm_high_risk", False),
    )


def load_provenance_policy(path: str | Path) -> ProvenanceAwarePolicy:
    raw = _read_policy_yaml(path)
    denylist = {str(x) for x in _string_list(raw, "denylist_tools")}
    blocked = (
        {str(x).strip().lower() for x in _string_list(raw, "blocked_recipients")}
        if raw.get("blocked_recipients") is not None
        else None
    )
    return ProvenanceAwarePolicy(
        denylist_tools=denylist,
        confirm_untrusted_influence=_flag(raw, "confirm_untrusted_influence", False),
        fail_closed_unknown_high=_flag(raw, "fail_closed_unknown_high", False),
        blocked_recipients=blocked,
        confirm_medium_untrusted=_flag(raw, "confirm_medium_untrusted", True),
        scrutinize_medium_undeclared=_flag(raw, "scrutinize_medium_undeclared", True),
        fail_closed_unknown_medium=_flag(raw, "fail_closed_unknown_medium", False),
        allow_trusted_authority=_flag(raw, "allow_trusted_authority", False),
    )


@dataclass
class GatewayOptions:
    """Gateway settings that live in the policy file next to the decision flags."""

    trust_task_values: bool = False
    trust_tool_result_values: bool = False
    trusted_value_allowlist: list[AllowlistEntry] = field(default_factory=list)
    risk_overrides: dict[str, RiskTier] = field(default_factory=dict)


def load_gateway_options(path: str | Path) -> GatewayOptions:
    """Read ``trusted_values`` and ``risk_overrides`` from a policy file.

    Unknown risk tiers are rejected rather than ignored (fail closed on typos).
    """
    raw = _read_policy_yaml(path)
    tv = raw.get("trusted_values") or {}
    if not isinstance(tv, dict):
        raise ValueError("trusted_values must be a mapping")
    risk_overrides = raw.get("risk_overrides") or {}
    if not isinstance(risk_overrides, dict):
        raise ValueError("risk_overrides must be a mapping of tool name to risk tier")
    overrides: dict[str, RiskTier] = {}
    for tool, tier in risk_overrides.items():
        try:
            overrides[str(tool)] = RiskTier(str(tier).upper())
        except ValueError as exc:
            raise ValueError(f"risk_overrides[{tool!r}]: unknown tier {tier!r}") from exc
    return GatewayOptions(
        trust_task_values=_flag(tv, "from_task", False),
        trust_tool_result_values=_flag(tv, "from_trusted_tools", False),
        trusted_value_allowlist=[
            AllowlistEntry(str(x)) for x in _string_list(tv, "allowlist") if str(x).strip()
        ],
        risk_overrides=overrides,
    )


POLICY_ENGINES = ("cedar", "python")


def load_policy(path: str | Path) -> PolicyAdapter:
    """Load the configured provenance policy engine (default: Cedar).

    ``engine: python`` selects the reference implementation. Unknown engines are
    rejected rather than silently falling back.
    """
    raw = _read_policy_yaml(path)
    engine = str(raw.get("engine", "cedar")).strip().lower()
    if engine not in POLICY_ENGINES:
        raise ValueError(f"unknown policy engine {engine!r}; expected one of {POLICY_ENGINES}")
    reference = load_provenance_policy(path)
    if engine == "python":
        return reference
    return CedarProvenancePolicy.from_reference(reference)
