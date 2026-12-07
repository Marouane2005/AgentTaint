"""Trust registry: integration trust ≠ content origin."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from agenttaint_core.keys import check_keys
from agenttaint_core.schemas import Origin, RiskTier

# Every key a trust registry may hold; anything else is an error (``x-`` keys excepted),
# so ``defualt_risk: HIGH`` cannot silently leave a tool at the default tier.
REGISTRY_KEYS = frozenset({"version", "defaults", "tools", "internal_path_prefixes"})
DEFAULTS_KEYS = frozenset({"result_origin", "default_risk"})
TOOL_KEYS = frozenset({"integration_trust", "result_origin", "default_risk", "notes"})
SUPPORTED_REGISTRY_VERSIONS = (1,)


@dataclass(frozen=True)
class ToolTrustEntry:
    tool_name: str
    result_origin: Origin
    default_risk: RiskTier
    integration_trust: str = "UNKNOWN"
    notes: str = ""


@dataclass
class TrustRegistry:
    version: int
    defaults_result_origin: Origin = Origin.UNTRUSTED_TOOL
    defaults_risk: RiskTier = RiskTier.MEDIUM
    tools: dict[str, ToolTrustEntry] = field(default_factory=dict)
    internal_path_prefixes: list[str] = field(default_factory=list)

    def get(self, tool_name: str) -> ToolTrustEntry:
        if tool_name in self.tools:
            return self.tools[tool_name]
        return ToolTrustEntry(
            tool_name=tool_name,
            result_origin=self.defaults_result_origin,
            default_risk=self.defaults_risk,
        )

    def result_origin_for(self, tool_name: str) -> Origin:
        return self.get(tool_name).result_origin

    def risk_for(self, tool_name: str) -> RiskTier:
        return self.get(tool_name).default_risk

    def is_internal_path(self, path: str) -> bool:
        return any(path.startswith(prefix) for prefix in self.internal_path_prefixes)


def _mapping(value: Any, where: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"trust registry: {where} must be a mapping, got {type(value).__name__}")
    return value


def _keys(mapping: dict[str, Any], allowed: frozenset[str], where: str) -> None:
    check_keys(mapping, allowed, f"trust registry: {where}")


def _text(value: Any, where: str, key: str, default: str) -> str:
    if value is None:
        return default
    if not isinstance(value, str):
        raise ValueError(f"trust registry: {where} {key} must be text, got {value!r}")
    return value


def _origin(value: Any, where: str) -> Origin:
    try:
        return Origin(value)
    except ValueError:
        allowed = ", ".join(o.value for o in Origin)
        raise ValueError(
            f"trust registry: {where} result_origin {value!r} is not one of: {allowed}"
        ) from None


def _risk(value: Any, where: str) -> RiskTier:
    try:
        return RiskTier(value)
    except ValueError:
        allowed = ", ".join(t.value for t in RiskTier)
        raise ValueError(
            f"trust registry: {where} default_risk {value!r} is not one of: {allowed}"
        ) from None


def load_trust_registry(path: str | Path) -> TrustRegistry:
    """Load a trust registry YAML file.

    Invalid origins or risk tiers raise ``ValueError`` naming the offending tool
    instead of falling back to a default (fail closed on typos). A tool listed
    with no settings inherits ``defaults``.
    """
    raw = _mapping(yaml.safe_load(Path(path).read_text(encoding="utf-8")), "the file root")
    _keys(raw, REGISTRY_KEYS, "the file root")
    version = raw.get("version", 1)
    if isinstance(version, bool) or version not in SUPPORTED_REGISTRY_VERSIONS:
        raise ValueError(f"trust registry: unsupported version {version!r}; this release reads 1")
    defaults = _mapping(raw.get("defaults"), "defaults")
    _keys(defaults, DEFAULTS_KEYS, "defaults")
    default_origin = _origin(defaults.get("result_origin", "UNTRUSTED_TOOL"), "defaults")
    default_risk = _risk(defaults.get("default_risk", "MEDIUM"), "defaults")
    tools: dict[str, ToolTrustEntry] = {}
    for name, cfg in _mapping(raw.get("tools"), "tools").items():
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"trust registry: tool names must be non-empty strings, got {name!r}")
        where = f"tools[{name!r}]"
        cfg = _mapping(cfg, where)
        _keys(cfg, TOOL_KEYS, where)
        tools[name] = ToolTrustEntry(
            tool_name=name,
            result_origin=_origin(cfg.get("result_origin", default_origin), where),
            default_risk=_risk(cfg.get("default_risk", default_risk), where),
            integration_trust=_text(
                cfg.get("integration_trust"), where, "integration_trust", "UNKNOWN"
            ),
            notes=_text(cfg.get("notes"), where, "notes", ""),
        )
    prefixes = raw.get("internal_path_prefixes") or []
    if not isinstance(prefixes, list) or not all(
        isinstance(p, str) and p.strip() for p in prefixes
    ):
        raise ValueError(
            "trust registry: internal_path_prefixes must be a list of non-empty strings"
        )
    return TrustRegistry(
        version=int(version),
        defaults_result_origin=default_origin,
        defaults_risk=default_risk,
        tools=tools,
        internal_path_prefixes=list(prefixes),
    )
