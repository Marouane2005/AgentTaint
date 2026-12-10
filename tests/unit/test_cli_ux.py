"""CLI usability: colored verdicts, actionable errors, init defaults, connect/doctor."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from agenttaint_cli import config as cfgmod
from agenttaint_cli import ui
from agenttaint_cli.main import main


@pytest.fixture(autouse=True)
def _restore_environ() -> Iterator[None]:
    """CLI commands export .env values into os.environ; undo that after each test."""
    saved = dict(os.environ)
    yield
    os.environ.clear()
    os.environ.update(saved)


@pytest.fixture(autouse=True)
def _reset_color(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    ui.set_no_color(False)


def test_verdicts_are_color_coded_when_color_is_forced(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert "\x1b[32m" in ui.verdict("ALLOW")
    assert "\x1b[33m" in ui.verdict("CONFIRM")
    assert "\x1b[31m" in ui.verdict("BLOCK")


def test_no_color_and_non_tty_produce_plain_text(monkeypatch: pytest.MonkeyPatch) -> None:
    assert ui.verdict("BLOCK").strip() == "BLOCK"  # pytest stdout is not a TTY
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.setenv("NO_COLOR", "1")
    assert "\x1b[" not in ui.verdict("BLOCK")
    monkeypatch.delenv("NO_COLOR")
    ui.set_no_color(True)
    assert "\x1b[" not in ui.verdict("ALLOW")


def test_error_prints_problem_and_fix_on_stderr(capsys: pytest.CaptureFixture[str]) -> None:
    ui.error("something broke", "do this")
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "error: something broke" in captured.err and "fix:" in captured.err
    assert "do this" in captured.err


def test_missing_config_error_explains_the_fix(tmp_path: Path) -> None:
    with pytest.raises(cfgmod.ConfigError, match="agenttaint init"):
        cfgmod.load_config(tmp_path / "nope.yaml")


def test_missing_placeholder_error_names_the_env_file(tmp_path: Path) -> None:
    path = tmp_path / "agenttaint.yaml"
    path.write_text("version: 1\nstorage:\n  database_url: ${NOPE_NOT_SET}\n")
    with pytest.raises(cfgmod.ConfigError, match=r"\.env"):
        cfgmod.load_config(path)


def test_cli_missing_config_exits_with_hint(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc = main(["proxy", "--config", str(tmp_path / "agenttaint.yaml")])
    err = capsys.readouterr().err
    assert rc == 2 and "agenttaint init" in err and "fix:" in err


def test_init_default_backend_is_absolute_and_sandbox_created(tmp_path: Path) -> None:
    assert main(["init", str(tmp_path)]) == 0
    cfg = cfgmod.load_config(tmp_path / "agenttaint.yaml")
    assert cfg.backend_command[-1] == str((tmp_path / "sandbox").resolve())
    assert (tmp_path / "sandbox").is_dir()


def test_init_backend_flag_sets_command(tmp_path: Path) -> None:
    assert main(["init", str(tmp_path), "--backend", 'npx -y my-server "/a b"']) == 0
    cfg = cfgmod.load_config(tmp_path / "agenttaint.yaml")
    assert cfg.backend_command == ["npx", "-y", "my-server", "/a b"]
    assert not (tmp_path / "sandbox").exists()


def test_init_rejects_bad_backend(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["init", str(tmp_path), "--backend", 'npx "unterminated']) == 2
    assert "fix:" in capsys.readouterr().err


@pytest.mark.parametrize("client", ["claude-desktop", "cursor"])
def test_connect_prints_valid_json_snippet(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], client: str
) -> None:
    main(["init", str(tmp_path)])
    capsys.readouterr()
    assert main(["connect", client, "--config", str(tmp_path / "agenttaint.yaml")]) == 0
    out = capsys.readouterr().out
    entry = json.loads(out[out.index("{") :])["mcpServers"]["agenttaint-protected"]
    assert Path(entry["command"]).is_absolute()  # GUI clients do not inherit venv PATH
    assert entry["args"][-3:-1] == ["proxy", "--config"]
    assert entry["args"][-1] == str((tmp_path / "agenttaint.yaml").resolve())


def test_connect_claude_code_prints_add_command(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    main(["init", str(tmp_path)])
    capsys.readouterr()
    assert main(["connect", "claude-code", "--config", str(tmp_path / "agenttaint.yaml")]) == 0
    out = capsys.readouterr().out
    assert out.startswith("claude mcp add agenttaint -- /")
    assert " proxy --config " in out


def test_connect_without_config_fails_with_hint(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["connect", "cursor", "--config", str(tmp_path / "missing.yaml")]) == 1
    assert "agenttaint init" in capsys.readouterr().err


def test_doctor_reports_failures_with_fixes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGENTTAINT_CONFIRM_SECRET", raising=False)
    (tmp_path / "agenttaint.yaml").write_text(
        'version: 1\nbackend:\n  command: ["definitely-not-a-real-binary-xyz"]\n'
    )
    assert main(["doctor", "--config", str(tmp_path / "agenttaint.yaml")]) == 1
    out = capsys.readouterr().out
    assert "FAIL" in out and "fix:" in out and "definitely-not-a-real-binary-xyz" in out


def test_init_flow_then_doctor_passes_core_checks(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    for key in cfgmod.read_env_file(tmp_path / ".env"):
        monkeypatch.delenv(key, raising=False)
    main(["init", str(tmp_path), "--backend", "python3 -m http.server"])
    capsys.readouterr()
    main(["doctor", "--config", str(tmp_path / "agenttaint.yaml")])
    out = capsys.readouterr().out
    assert "config loads" in out
    assert "[FAIL] AGENTTAINT_CONFIRM_SECRET" not in out
    assert "[FAIL] backend executable" not in out


@pytest.mark.parametrize(
    ("body", "match"),
    [
        ("policy: strict", "policy must be a mapping"),
        ("storage: [a, b]", "storage must be a mapping"),
        ("backend: npx", "backend must be a mapping"),
        ("dashboard: 8080", "dashboard must be a mapping"),
        ("dashboard:\n  port: abc", "dashboard.port must be a port number"),
        ("dashboard:\n  port: 70000", "dashboard.port must be a port number"),
        ('backend:\n  command: "npx \'unterminated"', "backend.command could not be parsed"),
        ("observability:\n  otel: maybe", "observability.otel must be true or false"),
    ],
)
def test_malformed_config_raises_config_error(tmp_path: Path, body: str, match: str) -> None:
    path = tmp_path / "agenttaint.yaml"
    path.write_text(f"version: 1\n{body}\n")
    with pytest.raises(cfgmod.ConfigError, match=match):
        cfgmod.load_config(path, load_dotenv=False)


@pytest.mark.parametrize(("raw", "expected"), [("false", False), ("true", True), ("0", False)])
def test_otel_flag_from_placeholder_is_parsed_not_truthy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raw: str, expected: bool
) -> None:
    monkeypatch.setenv("AT_TEST_OTEL", raw)
    path = tmp_path / "agenttaint.yaml"
    path.write_text("version: 1\nobservability:\n  otel: ${AT_TEST_OTEL}\n")
    assert cfgmod.load_config(path, load_dotenv=False).otel is expected


def test_cli_malformed_config_exits_with_hint_not_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "agenttaint.yaml"
    path.write_text("version: 1\npolicy: strict\n")
    rc = main(["doctor", "--config", str(path)])
    err = capsys.readouterr().err
    assert rc != 0 and "policy must be a mapping" in err
    assert "Traceback" not in err


def test_doctor_validates_policy_and_trust_registry_contents(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    main(["init", str(tmp_path), "--backend", "python3 -m http.server"])
    capsys.readouterr()
    config = str(tmp_path / "agenttaint.yaml")
    main(["doctor", "--config", config])
    out = capsys.readouterr().out
    assert "[OK  ] policy file valid" in out and "[OK  ] trust registry valid" in out

    (tmp_path / "policies" / "provenance_policy.yaml").write_text(
        'allow_trusted_authority: "false"\n'
    )
    (tmp_path / "policies" / "trust_registry.yaml").write_text(
        "tools:\n  email.send:\n    default_risk: CRITICAL\n"
    )
    assert main(["doctor", "--config", config]) == 1
    out = capsys.readouterr().out
    assert "[FAIL] policy file valid: policy flag 'allow_trusted_authority'" in out
    assert "[FAIL] trust registry valid: trust registry: tools['email.send']" in out


def test_doctor_names_the_policy_preset_or_custom(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    main(["init", str(tmp_path), "--preset", "balanced", "--backend", "python3 -m http.server"])
    capsys.readouterr()
    config = str(tmp_path / "agenttaint.yaml")
    assert main(["doctor", "--config", config]) == 0
    assert "policy preset: balanced" in capsys.readouterr().out

    policy = tmp_path / "policies" / "provenance_policy.yaml"
    body = policy.read_bytes().replace(b"# Balanced preset:", b"# balanced preset:", 1)
    policy.write_bytes(body)
    assert main(["doctor", "--config", config]) == 0
    out = capsys.readouterr().out
    assert "policy preset: custom policy (does not match a preset)" in out
    assert "policy preset: balanced" not in out
    assert policy.read_bytes() == body  # doctor is read-only


def test_report_rejects_out_of_range_since(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    main(["init", str(tmp_path), "--backend", "python3 -m http.server"])
    capsys.readouterr()
    config = str(tmp_path / "agenttaint.yaml")
    assert main(["report", "--config", config, "--since", "99999999d"]) == 2
    assert "--since" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["log", "report"])
def test_limit_must_be_positive(command: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main([command, "--limit", "-5"])
    assert exc.value.code == 2
    assert "must be at least 1" in capsys.readouterr().err
