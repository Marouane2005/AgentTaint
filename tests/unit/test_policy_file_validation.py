"""Policy and trust-registry files are validated strictly (fail closed on typos)."""

from __future__ import annotations

from pathlib import Path

import pytest
from agenttaint_core.paths import PRESETS, packaged_preset
from agenttaint_core.schemas import Origin, RiskTier
from agenttaint_policy.loader import (
    load_gateway_options,
    load_policy,
    load_provenance_policy,
    load_stub_policy,
)
from agenttaint_provenance.trust import load_trust_registry

REPO = Path(__file__).resolve().parents[2]


def _write(tmp_path: Path, body: str, name: str = "policy.yaml") -> Path:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "path",
    [
        REPO / "policies" / "provenance_policy.yaml",
        *(packaged_preset(name) for name in PRESETS),
    ],
    ids=lambda p: p.name,
)
def test_shipped_policies_still_load(path: Path) -> None:
    load_policy(path)
    load_gateway_options(path)


def test_shipped_stub_policy_still_loads() -> None:
    load_stub_policy(REPO / "policies" / "stub_policy.yaml")


def test_quoted_false_is_rejected_not_truthy(tmp_path: Path) -> None:
    # bool("false") is True: this used to silently *enable* the flag.
    path = _write(tmp_path, 'allow_trusted_authority: "false"\n')
    with pytest.raises(ValueError, match="allow_trusted_authority"):
        load_provenance_policy(path)


def test_trusted_values_flags_are_strict(tmp_path: Path) -> None:
    path = _write(tmp_path, "trusted_values:\n  from_task: 'no'\n")
    with pytest.raises(ValueError, match="from_task"):
        load_gateway_options(path)


def test_real_booleans_are_honoured(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "confirm_untrusted_influence: true\nallow_trusted_authority: false\n",
    )
    policy = load_provenance_policy(path)
    assert policy.confirm_untrusted_influence is True
    assert policy.allow_trusted_authority is False


def test_empty_policy_file_uses_defaults(tmp_path: Path) -> None:
    policy = load_provenance_policy(_write(tmp_path, ""))
    assert policy.confirm_medium_untrusted is True
    assert policy.allow_trusted_authority is False


@pytest.mark.parametrize(
    ("body", "match"),
    [
        ("- a\n- b\n", "root must be a mapping"),
        ("denylist_tools: shell.exec\n", "denylist_tools"),
        ("risk_overrides: [email.send]\n", "risk_overrides must be a mapping"),
    ],
)
def test_malformed_policy_structure_is_rejected(tmp_path: Path, body: str, match: str) -> None:
    path = _write(tmp_path, body)
    with pytest.raises(ValueError, match=match):
        load_policy(path)
        load_gateway_options(path)


def test_trust_registry_tool_without_settings_inherits_defaults(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "version: 1\ndefaults:\n  result_origin: UNTRUSTED_TOOL\n  default_risk: HIGH\n"
        "tools:\n  custom.tool:\n",
        "trust.yaml",
    )
    registry = load_trust_registry(path)
    assert registry.result_origin_for("custom.tool") == Origin.UNTRUSTED_TOOL
    assert registry.risk_for("custom.tool") == RiskTier.HIGH


def test_trust_registry_bad_tier_names_the_tool(tmp_path: Path) -> None:
    path = _write(tmp_path, "tools:\n  email.send:\n    default_risk: CRITICAL\n", "trust.yaml")
    with pytest.raises(ValueError, match=r"email\.send.*CRITICAL.*LOW, MEDIUM, HIGH"):
        load_trust_registry(path)


def test_trust_registry_bad_origin_names_the_tool(tmp_path: Path) -> None:
    path = _write(tmp_path, "tools:\n  web.fetch:\n    result_origin: SAFE\n", "trust.yaml")
    with pytest.raises(ValueError, match=r"web\.fetch.*SAFE"):
        load_trust_registry(path)


def test_shipped_trust_registries_still_load() -> None:
    for name in ("trust_registry.yaml", "agentdojo_trust_registry.yaml"):
        assert load_trust_registry(REPO / "policies" / name).tools
