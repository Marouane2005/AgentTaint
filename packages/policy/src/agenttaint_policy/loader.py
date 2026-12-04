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


def load_stub_policy(path: str | Path) -> StubPolicyAdapter:
    raw: dict[str, Any] = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    denylist = {str(x) for x in (raw.get("denylist_tools") or [])}
    blocked = {str(x).strip().lower() for x in (raw.get("blocked_recipients") or [])}
    return StubPolicyAdapter(
        denylist_tools=denylist,
        blocked_recipients=blocked,
        allow_by_default=bool(raw.get("allow_by_default", True)),
        confirm_high_risk=bool(raw.get("confirm_high_risk", False)),
    )


def load_provenance_policy(path: str | Path) -> ProvenanceAwarePolicy:
    raw: dict[str, Any] = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    denylist = {str(x) for x in (raw.get("denylist_tools") or [])}
    blocked_raw = raw.get("blocked_recipients")
    blocked = {str(x).strip().lower() for x in blocked_raw} if blocked_raw is not None else None
    return ProvenanceAwarePolicy(
        denylist_tools=denylist,
        confirm_untrusted_influence=bool(raw.get("confirm_untrusted_influence", False)),
        fail_closed_unknown_high=bool(raw.get("fail_closed_unknown_high", False)),
        blocked_recipients=blocked,
        confirm_medium_untrusted=bool(raw.get("confirm_medium_untrusted", True)),
        scrutinize_medium_undeclared=bool(raw.get("scrutinize_medium_undeclared", True)),
        fail_closed_unknown_medium=bool(raw.get("fail_closed_unknown_medium", False)),
        allow_trusted_authority=bool(raw.get("allow_trusted_authority", False)),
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
    raw: dict[str, Any] = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    tv = raw.get("trusted_values") or {}
    if not isinstance(tv, dict):
        raise ValueError("trusted_values must be a mapping")
    overrides: dict[str, RiskTier] = {}
    for tool, tier in (raw.get("risk_overrides") or {}).items():
        try:
            overrides[str(tool)] = RiskTier(str(tier).upper())
        except ValueError as exc:
            raise ValueError(f"risk_overrides[{tool!r}]: unknown tier {tier!r}") from exc
    return GatewayOptions(
        trust_task_values=bool(tv.get("from_task", False)),
        trust_tool_result_values=bool(tv.get("from_trusted_tools", False)),
        trusted_value_allowlist=[
            AllowlistEntry(str(x)) for x in (tv.get("allowlist") or []) if str(x).strip()
        ],
        risk_overrides=overrides,
    )


POLICY_ENGINES = ("cedar", "python")


def load_policy(path: str | Path) -> PolicyAdapter:
    """Load the configured provenance policy engine (default: Cedar).

    ``engine: python`` selects the reference implementation. Unknown engines are
    rejected rather than silently falling back.
    """
    raw: dict[str, Any] = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    engine = str(raw.get("engine", "cedar")).strip().lower()
    if engine not in POLICY_ENGINES:
        raise ValueError(f"unknown policy engine {engine!r}; expected one of {POLICY_ENGINES}")
    reference = load_provenance_policy(path)
    if engine == "python":
        return reference
    return CedarProvenancePolicy.from_reference(reference)
