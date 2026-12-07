"""Strict configuration keys (audit finding M-1).

A misspelled key in a policy file or trust registry must fail loudly, never load as
"rule absent". ``agenttaint.yaml`` reports unknown keys as warnings for now (errors
with AGENTTAINT_STRICT_CONFIG=1) so existing deployments keep starting.
"""

from __future__ import annotations

import argparse
import textwrap
from pathlib import Path

import pytest
import yaml
from agenttaint_cli.config import ConfigError, load_config
from agenttaint_core.keys import check_keys, describe_unknown, unknown_keys
from agenttaint_policy.loader import (
    load_gateway_options,
    load_policy,
    load_provenance_policy,
    load_stub_policy,
)
from agenttaint_provenance.trust import load_trust_registry

ROOT = Path(__file__).resolve().parents[2]
CORE_DEFAULTS = ROOT / "packages" / "core" / "src" / "agenttaint_core" / "defaults"


def _write(tmp_path: Path, name: str, body: str) -> Path:
    path = tmp_path / name
    path.write_text(textwrap.dedent(body), encoding="utf-8")
    return path


# --- the shared helper ---------------------------------------------------------------


def test_unknown_keys_skips_allowed_and_extension_keys() -> None:
    assert unknown_keys({"a": 1, "x-note": 2, "b": 3, "X-upper": 4}, {"a"}) == ["b", "X-upper"]


def test_describe_unknown_suggests_close_matches() -> None:
    message = describe_unknown(["denylist_tool", "zzz"], ["denylist_tools", "engine"], "p.yaml")
    assert "'denylist_tool' (did you mean 'denylist_tools'?)" in message
    assert "'zzz'" in message and "did you mean 'engine'" not in message
    assert "Allowed: denylist_tools, engine" in message and "'x-'" in message


def test_check_keys_raises_value_error() -> None:
    with pytest.raises(ValueError, match="unknown key 'b'"):
        check_keys({"b": 1}, {"a"}, "here")
    check_keys({"a": 1, "x-b": 2}, {"a"}, "here")


# --- shipped files keep loading (compatibility) --------------------------------------

PROVENANCE_FILES = sorted(
    [ROOT / "policies" / "provenance_policy.yaml"]
    + list((ROOT / "policies" / "presets").glob("*.yaml"))
    + [CORE_DEFAULTS / "provenance_policy.yaml"]
    + list((CORE_DEFAULTS / "presets").glob("*.yaml"))
)
REGISTRY_FILES = sorted(
    [
        ROOT / "policies" / "trust_registry.yaml",
        ROOT / "policies" / "agentdojo_trust_registry.yaml",
        CORE_DEFAULTS / "trust_registry.yaml",
    ]
)


@pytest.mark.parametrize("path", PROVENANCE_FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_shipped_policies_load(path: Path) -> None:
    load_policy(path)
    load_gateway_options(path)


def test_shipped_stub_policy_loads() -> None:
    load_stub_policy(ROOT / "policies" / "stub_policy.yaml")


@pytest.mark.parametrize("path", REGISTRY_FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_shipped_trust_registries_load(path: Path) -> None:
    assert load_trust_registry(path).tools


def test_preset_count_is_what_we_expect() -> None:
    assert len(PROVENANCE_FILES) == 8


# --- policy files ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "bad", "hint"),
    [
        ("denylist_tool: [shell.exec]\n", "denylist_tool", "denylist_tools"),
        ("confirm_untrusted_influnce: true\n", "confirm_untrusted_influnce", None),
        ("fail_closed_unknown_hgih: true\n", "fail_closed_unknown_hgih", None),
        ("blocked_recipient: [a@example.com]\n", "blocked_recipient", "blocked_recipients"),
        ("risk_override: {email.send: HIGH}\n", "risk_override", "risk_overrides"),
        ("trusted_value: {from_task: true}\n", "trusted_value", "trusted_values"),
        ("engin: python\n", "engin", "engine"),
        ("allow_by_default: true\n", "allow_by_default", None),  # stub-only key
    ],
)
def test_unknown_policy_keys_are_errors(
    tmp_path: Path, body: str, bad: str, hint: str | None
) -> None:
    path = _write(tmp_path, "policy.yaml", body)
    for loader in (load_policy, load_provenance_policy, load_gateway_options):
        with pytest.raises(ValueError, match=f"unknown key '{bad}'") as exc:
            loader(path)
        if hint:
            assert f"did you mean '{hint}'" in str(exc.value)


def test_unknown_policy_key_typo_suggestion_for_flag(tmp_path: Path) -> None:
    path = _write(tmp_path, "policy.yaml", "confirm_untrusted_influnce: true\n")
    with pytest.raises(ValueError, match="did you mean 'confirm_untrusted_influence'"):
        load_policy(path)


def test_unknown_trusted_values_key(tmp_path: Path) -> None:
    path = _write(tmp_path, "policy.yaml", "trusted_values:\n  from_tasks: true\n")
    with pytest.raises(ValueError, match="trusted_values: unknown key 'from_tasks'"):
        load_gateway_options(path)


@pytest.mark.parametrize(
    "body",
    ["denylist_tool: [shell.exec]\n", "engine: cedar\n", "confirm_hgih_risk: true\n"],
)
def test_unknown_stub_policy_keys_are_errors(tmp_path: Path, body: str) -> None:
    path = _write(tmp_path, "stub_policy.yaml", body)
    with pytest.raises(ValueError, match="unknown key"):
        load_stub_policy(path)


def test_extension_keys_are_accepted(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "policy.yaml",
        """
        x-owner: security team
        x-reviewed: 2026-12-01
        denylist_tools: [shell.exec]
        trusted_values:
          x-note: "task values only"
          from_task: true
        """,
    )
    policy = load_provenance_policy(path)
    assert policy.denylist_tools == {"shell.exec"}
    assert load_gateway_options(path).trust_task_values is True


@pytest.mark.parametrize(
    ("body", "match"),
    [
        ("denylist_tools: [null]\n", r"denylist_tools\[0\] must be a non-empty string"),
        ("denylist_tools: [123]\n", r"denylist_tools\[0\] must be a non-empty string"),
        ("denylist_tools: ['']\n", r"denylist_tools\[0\] must be a non-empty string"),
        ("denylist_tools: shell.exec\n", "must be a list"),
        ("blocked_recipients: [null]\n", r"blocked_recipients\[0\]"),
        ("blocked_recipients: {a: b}\n", "must be a list"),
        ("trusted_values: {allowlist: [null]}\n", r"allowlist\[0\]"),
        ("trusted_values: [from_task]\n", "trusted_values must be a mapping"),
        ("risk_overrides: {email.send: 3}\n", "risk_overrides entries"),
        ("risk_overrides: {null: HIGH}\n", "risk_overrides entries"),
        ("risk_overrides: {email.send: EXTREME}\n", "unknown tier"),
        ("risk_overrides: [email.send]\n", "risk_overrides must be a mapping"),
        ("confirm_untrusted_influence: 'false'\n", "must be true or false"),
        ("version: 2\n", "unsupported policy version 2"),
        ("version: true\n", "unsupported policy version True"),
        ("version: '1'\n", "unsupported policy version '1'"),
        ("engine: rego\n", "unknown policy engine"),
        ("- denylist_tools\n", "root must be a mapping"),
        ("just a string\n", "root must be a mapping"),
    ],
)
def test_malformed_policy_values_are_errors(tmp_path: Path, body: str, match: str) -> None:
    path = _write(tmp_path, "policy.yaml", body)
    with pytest.raises(ValueError, match=match):
        load_policy(path)
        load_gateway_options(path)


def test_null_denylist_entry_no_longer_becomes_the_string_none(tmp_path: Path) -> None:
    path = _write(tmp_path, "stub_policy.yaml", "denylist_tools: [null, shell.exec]\n")
    with pytest.raises(ValueError, match="non-empty string"):
        load_stub_policy(path)


def test_invalid_yaml_syntax_is_an_error(tmp_path: Path) -> None:
    path = _write(tmp_path, "policy.yaml", "denylist_tools: [shell.exec\n")
    with pytest.raises(yaml.YAMLError):
        load_policy(path)


def test_empty_policy_still_loads_defaults(tmp_path: Path) -> None:
    path = _write(tmp_path, "policy.yaml", "")
    load_policy(path)
    assert load_gateway_options(path).risk_overrides == {}


def test_proxy_refuses_to_start_on_unknown_policy_key(tmp_path: Path) -> None:
    from agenttaint_mcp_proxy.server import build_gateway_from_paths

    policy = _write(tmp_path, "policy.yaml", "denylist_tool: [email.send]\n")
    with pytest.raises(ValueError, match="did you mean 'denylist_tools'"):
        build_gateway_from_paths(
            backend=object(),  # type: ignore[arg-type]
            policy_path=policy,
            trust_registry_path=ROOT / "policies" / "trust_registry.yaml",
        )


# --- trust registry --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "match"),
    [
        ("tool:\n  email.send: {}\n", r"the file root: unknown key 'tool' \(did you mean 'tools'"),
        ("defaults:\n  default_rsk: HIGH\n", r"defaults: unknown key 'default_rsk'"),
        (
            "tools:\n  email.send:\n    defualt_risk: HIGH\n",
            r"tools\['email.send'\]: unknown key 'defualt_risk' \(did you mean 'default_risk'",
        ),
        (
            "tools:\n  email.read:\n    result_orgin: TRUSTED_TOOL\n",
            r"unknown key 'result_orgin' \(did you mean 'result_origin'",
        ),
        ("internal_path_prefix: [/srv]\n", "did you mean 'internal_path_prefixes'"),
    ],
)
def test_unknown_trust_registry_keys_are_errors(tmp_path: Path, body: str, match: str) -> None:
    path = _write(tmp_path, "trust.yaml", body)
    with pytest.raises(ValueError, match=match):
        load_trust_registry(path)


@pytest.mark.parametrize(
    ("body", "match"),
    [
        ("tools:\n  123: {}\n", "tool names must be non-empty strings"),
        ("tools:\n  email.send: [HIGH]\n", "must be a mapping"),
        ("tools: [email.send]\n", "tools must be a mapping"),
        ("tools:\n  email.send: {default_risk: EXTREME}\n", "default_risk 'EXTREME'"),
        ("tools:\n  email.send: {result_origin: SOMEWHERE}\n", "result_origin 'SOMEWHERE'"),
        ("tools:\n  email.send: {notes: 5}\n", "notes must be text"),
        ("tools:\n  email.send: {integration_trust: [a]}\n", "integration_trust must be text"),
        ("internal_path_prefixes: /srv\n", "internal_path_prefixes must be a list"),
        ("internal_path_prefixes: [null]\n", "internal_path_prefixes must be a list"),
        ("version: 2\n", "unsupported version 2"),
        ("- tools\n", "the file root must be a mapping"),
    ],
)
def test_malformed_trust_registry_values_are_errors(tmp_path: Path, body: str, match: str) -> None:
    path = _write(tmp_path, "trust.yaml", body)
    with pytest.raises(ValueError, match=match):
        load_trust_registry(path)


def test_trust_registry_extension_keys_and_null_notes(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "trust.yaml",
        """
        version: 1
        x-source: generated by our inventory script
        defaults:
          x-why: everything external is untrusted
          default_risk: MEDIUM
        tools:
          x-not-a-tool-name-just-a-tool: {}
          email.send:
            x-ticket: SEC-12
            default_risk: HIGH
            notes:
        """,
    )
    registry = load_trust_registry(path)
    assert registry.risk_for("email.send").value == "HIGH"
    assert registry.get("email.send").notes == ""
    # Tool names are data, not schema keys: an x- name is still a tool.
    assert "x-not-a-tool-name-just-a-tool" in registry.tools


# --- agenttaint.yaml -------------------------------------------------------------------


def _config(tmp_path: Path, body: str) -> Path:
    return _write(tmp_path, "agenttaint.yaml", "version: 1\n" + body)


def test_template_config_has_no_warnings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    template = ROOT / "packages" / "cli" / "src" / "agenttaint_cli" / "templates"
    monkeypatch.setenv("AGENTTAINT_DATABASE_URL", "sqlite+pysqlite:///:memory:")
    monkeypatch.setenv("AGENTTAINT_SECURITY_DB_URL", "sqlite+pysqlite:///:memory:")
    cfg = load_config(template / "agenttaint.yaml", load_dotenv=False)
    assert cfg.warnings == []


def test_unknown_root_key_is_a_warning_with_hint(tmp_path: Path) -> None:
    cfg = load_config(_config(tmp_path, "polcy:\n  file: ./p.yaml\n"), load_dotenv=False)
    assert cfg.policy_file is None
    assert len(cfg.warnings) == 1
    assert "agenttaint.yaml: unknown key 'polcy' (did you mean 'policy'?)" in cfg.warnings[0]


@pytest.mark.parametrize(
    ("body", "section", "bad", "hint"),
    [
        ("policy:\n  fiel: ./p.yaml\n", "policy", "fiel", "file"),
        ("policy:\n  trust_registery: ./t.yaml\n", "policy", "trust_registery", "trust_registry"),
        ("storage:\n  databse_url: sqlite://\n", "storage", "databse_url", "database_url"),
        ("backend:\n  cmd: [x]\n", "backend", "cmd", None),
        ("dashboard:\n  prot: 9000\n", "dashboard", "prot", "port"),
        ("observability:\n  json_logs: stderr\n", "observability", "json_logs", "json_log"),
    ],
)
def test_unknown_section_keys_are_warnings(
    tmp_path: Path, body: str, section: str, bad: str, hint: str | None
) -> None:
    cfg = load_config(_config(tmp_path, body), load_dotenv=False)
    assert len(cfg.warnings) == 1
    assert cfg.warnings[0].startswith(f"{section}: unknown key '{bad}'")
    if hint:
        assert f"did you mean '{hint}'" in cfg.warnings[0]


def test_extension_keys_in_config_are_silent(tmp_path: Path) -> None:
    cfg = load_config(
        _config(tmp_path, "x-team: platform\ndashboard:\n  x-note: behind nginx\n  port: 9000\n"),
        load_dotenv=False,
    )
    assert cfg.warnings == [] and cfg.dashboard_port == 9000


@pytest.mark.parametrize("value", ["1", "true", "yes"])
def test_strict_config_turns_warnings_into_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("AGENTTAINT_STRICT_CONFIG", value)
    path = _config(tmp_path, "polcy: {}\ndashboard:\n  prot: 1\n")
    with pytest.raises(ConfigError, match="'polcy'.*'prot'.*AGENTTAINT_STRICT_CONFIG is on"):
        load_config(path, load_dotenv=False)


def test_strict_config_off_values_keep_warnings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTTAINT_STRICT_CONFIG", "0")
    cfg = load_config(_config(tmp_path, "polcy: {}\n"), load_dotenv=False)
    assert cfg.warnings


@pytest.mark.parametrize(
    ("body", "match"),
    [
        ("policy: strict\n", "policy must be a mapping"),
        ("dashboard:\n  port: high\n", "must be a port number"),
        ("dashboard:\n  auth: maybe\n", "dashboard.auth"),
        ("observability:\n  otel: perhaps\n", "must be true or false"),
        ("backend:\n  command: [1, 2]\n", "must be a list of strings"),
    ],
)
def test_malformed_config_values_are_still_errors(tmp_path: Path, body: str, match: str) -> None:
    with pytest.raises(ConfigError, match=match):
        load_config(_config(tmp_path, body), load_dotenv=False)


def test_config_warnings_go_to_stderr_not_stdout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agenttaint_cli.main import _load

    path = _config(tmp_path, "polcy: {}\n")
    _load(argparse.Namespace(config=str(path)))
    captured = capsys.readouterr()
    assert captured.out == ""  # stdout carries the MCP protocol for `agenttaint proxy`
    assert "agenttaint: warning: agenttaint.yaml: unknown key 'polcy'" in captured.err


def test_doctor_reports_unknown_keys(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from agenttaint_cli.main import main

    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / "p.yaml").write_text("denylist_tool: [email.send]\n")
    (tmp_path / "policies" / "t.yaml").write_text("tools:\n  email.send:\n    defualt_risk: HIGH\n")
    path = _config(
        tmp_path,
        "polcy: {}\npolicy:\n  file: policies/p.yaml\n  trust_registry: policies/t.yaml\n",
    )
    assert main(["doctor", "--config", str(path)]) == 1
    out = capsys.readouterr().out
    assert "[FAIL] agenttaint.yaml: unknown key 'polcy' (did you mean 'policy'?)" in out
    assert "[FAIL] policy file valid:" in out and "did you mean 'denylist_tools'" in out
    assert "[FAIL] trust registry valid:" in out and "did you mean 'default_risk'" in out
