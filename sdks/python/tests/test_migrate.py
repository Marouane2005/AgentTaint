"""Moves an installation of ``agenttaint`` 1.0.2, made by that package itself."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest
from conftest import verify

pytest.importorskip("agenttaint_core", reason="needs the dependency group `reference`")

from agenttaint_audit.store import AuditStore  # noqa: E402
from agenttaint_cli.config import load_config  # noqa: E402
from agenttaint_cli.main import main as old_program  # noqa: E402
from agenttaint_core.schemas import (  # noqa: E402
    DecisionOutcome,
    ProvenanceStatus,
    RiskTier,
    ToolCallDecision,
)

from agenttaint_sdk import Gateway, Refused  # noqa: E402
from agenttaint_sdk.migrate import MigrationError, migrate  # noqa: E402

POLICY = "policies/provenance_policy.yaml"
REGISTRY = "policies/trust_registry.yaml"


@pytest.fixture
def old(tmp_path, monkeypatch):
    """Creates the old installation with a preset, and edits its files."""
    # The old package puts what `.env` has into the environment.
    for name in [n for n in os.environ if n.startswith("AGENTTAINT_") and n != "AGENTTAINT_BIN"]:
        monkeypatch.delenv(name)
    before = dict(os.environ)

    def create(preset=None, edits=()):
        folder = tmp_path / "old"
        more = ["--preset", preset] if preset else []
        assert old_program(["init", str(folder), *more]) == 0
        for name, text, other in edits:
            path = folder / name
            content = path.read_text()
            assert text in content
            path.write_text(content.replace(text, other))
        return folder / "agenttaint.yaml"

    yield create
    os.environ.clear()
    os.environ.update(before)


def settings(folder):
    return json.loads((folder / "agenttaint.json").read_text())


@pytest.mark.parametrize(
    "preset, expected",
    [
        ("strict", "strict"),
        ("balanced", "balanced"),
        ("permissive", "permissive"),
        # It holds calls to trusted recipients, which `balanced` would let through.
        (None, "strict"),
    ],
)
def test_presets(old, tmp_path, preset, expected):
    new = tmp_path / "new"
    migrate(old(preset), new)
    policy = settings(new)["policy"]
    assert policy["preset"] == expected
    assert policy["blocked_destinations"] == ["attacker@example.com"]


@pytest.mark.parametrize(
    "switch, other",
    [
        ("fail_closed_unknown_high: false", "fail_closed_unknown_high: true"),
        ("fail_closed_unknown_medium: false", "fail_closed_unknown_medium: true"),
        ("confirm_medium_untrusted: true", "confirm_medium_untrusted: false"),
        ("allow_trusted_authority: true", "allow_trusted_authority: false"),
    ],
)
def test_one_strict_switch_is_enough(old, tmp_path, switch, other):
    migrate(old("permissive", [(POLICY, switch, other)]), tmp_path / "new")
    assert settings(tmp_path / "new")["policy"]["preset"] == "strict"


def test_everything_moves_and_the_gateway_uses_it(old, tmp_path):
    source = old(
        "balanced",
        [
            (POLICY, "allowlist: []", 'allowlist: ["*@corp.example", "/srv/data/"]'),
            (POLICY, "denylist_tools: []", "denylist_tools: [admin.wipe]"),
            (POLICY, "risk_overrides: {}", "risk_overrides: {crm.export: HIGH}"),
            (REGISTRY, "tools:\n", "tools:\n  account.me: {result_origin: TRUSTED_TOOL}\n"),
        ],
    )
    store = AuditStore(load_config(source).database_url)
    for number in range(1003):
        store.record(
            ToolCallDecision(
                call_id=f"call-{number:04}",
                tool="email.send",
                risk_tier=RiskTier.HIGH,
                arguments_hash="0" * 64,
                provenance_status=ProvenanceStatus.UNKNOWN,
                decision=DecisionOutcome.CONFIRM,
            )
        )
    before = source.read_bytes()
    new = tmp_path / "new"
    command = [sys.executable, "-m", "agenttaint_sdk", "migrate", source, new]
    done = subprocess.run(command, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    assert source.read_bytes() == before

    found = settings(new)
    assert found["agent_id"] == "agent_default"
    assert found["policy"]["denylist_tools"] == ["admin.wipe"]
    # That one used to be an exact value and would now be a folder.
    assert found["allowlist"] == ["*@corp.example"]
    assert "'/srv/data/' was left out" in done.stdout
    assert found["default_risk"] == "medium"
    assert found["tools"]["crm.export"] == {"risk": "high", "result_trust": "untrusted"}
    assert found["tools"]["account.me"] == {"risk": "medium", "result_trust": "trusted"}
    assert found["tools"]["email.read"] == {"risk": "low", "result_trust": "untrusted"}

    archive = new / "decisions-before.jsonl"
    assert archive.stat().st_mode & 0o777 == 0o600
    decisions = [json.loads(line) for line in archive.read_text().splitlines()]
    assert [d["call_id"] for d in decisions] == [f"call-{n:04}" for n in range(1003)]
    assert "server-filesystem" in done.stdout

    with Gateway(new / "agenttaint.json") as gateway:
        gateway.call_tool("email.send", {"to": "dana@corp.example", "body": "hi"})
        with pytest.raises(Refused):
            gateway.call_tool("email.send", {"to": "attacker@example.com", "body": "hi"})
        with pytest.raises(Refused):
            gateway.call_tool("admin.wipe", {})
    # Old decisions are not passed off as signed ones.
    assert "call-0000" not in (new / "audit.log").read_text()
    assert verify(new / "audit.log", new / "log.pub").returncode == 0


@pytest.mark.parametrize(
    "edits, why",
    [
        ([("agenttaint.yaml", "version: 1", "version: 2")], "unsupported config version"),
        ([("agenttaint.yaml", "policy:\n", "polcy:\n")], "polcy"),
        ([(POLICY, "denylist_tools: []", "denylist_tool: [x]")], "denylist_tool"),
        ([(REGISTRY, "default_risk: HIGH", "default_risk: HIHG")], "HIHG"),
        ([(POLICY, "allowlist: []", 'allowlist: ["corp*"]')], "invalid allowlist entry"),
    ],
)
def test_nothing_is_guessed(old, tmp_path, edits, why):
    with pytest.raises(MigrationError, match=why):
        migrate(old("balanced", edits), tmp_path / "new")


def test_nothing_is_overwritten_and_a_missing_database_is_reported(old, tmp_path):
    source = old("balanced")
    (tmp_path / "new").mkdir()
    with pytest.raises(MigrationError, match="exists already"):
        migrate(source, tmp_path / "new")
    os.environ["AGENTTAINT_DATABASE_URL"] = f"sqlite+pysqlite:///{tmp_path}/gone.db"
    notes = migrate(source, tmp_path / "other")
    assert any("there is no audit database" in note for note in notes)
    assert not (tmp_path / "gone.db").exists()
