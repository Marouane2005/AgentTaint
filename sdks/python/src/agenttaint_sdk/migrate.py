"""Moves an installation of the Python package ``agenttaint`` 1.0 to the gateway.

``agenttaint-sdk migrate OLD/agenttaint.yaml NEW`` creates the folder NEW as
``agenttaint-gateway init`` does, with the settings, the policy and the trust
registry of the old one, and writes its audit database to a file. The old files
are read by the old package, so they mean what they meant there, and it has to
be installed next to this one. They stay as they are.

What has no equal becomes stricter, never more lenient, and is reported.
"""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
from pathlib import Path
from typing import Any

from .programs import GATEWAY, find_program

VERSION = "1.0."
DECISIONS = "decisions-before.jsonl"


class MigrationError(RuntimeError):
    """The old installation cannot be moved. Nothing uses the new folder yet."""


def _policy(old: Any, options: Any, notes: list[str]) -> dict[str, Any]:
    """The preset that is at least as strict as the old switches."""
    if (
        old.fail_closed_unknown_high
        or old.fail_closed_unknown_medium
        or not old.confirm_medium_untrusted
        or not old.allow_trusted_authority
    ):
        preset = "strict"
    elif old.confirm_untrusted_influence:
        preset = "permissive"
    else:
        preset = "balanced"
    notes.append(f"the policy switches became the preset `{preset}`")
    if preset == "strict" and not old.fail_closed_unknown_high:
        notes.append(
            "`strict` blocks high-risk calls of unknown origin, which were held before; "
            "`balanced` holds them, but allows calls to recipients that the task names"
        )
    if not options.trust_task_values:
        notes.append("the task was not trusted before: leave out `--task` to keep it so")
    return {
        "preset": preset,
        "denylist_tools": sorted(old.denylist_tools),
        "blocked_destinations": sorted(old.blocked_recipients or ()),
        "extra_policies": "",
    }


def _allowlist(options: Any, notes: list[str]) -> list[str]:
    kept = []
    for entry in options.trusted_value_allowlist:
        value = entry.pattern.strip()
        # The old package took it for one exact value. Now it is a whole folder.
        if value.endswith("/") and "://" not in value:
            notes.append(f"allowlist entry {value!r} was left out: it would now cover a folder")
        else:
            kept.append(value)
    return kept


def _tools(registry: Any, options: Any, notes: list[str]) -> dict[str, Any]:
    tools = {}
    for name in sorted(registry.tools.keys() | options.risk_overrides.keys()):
        risk = options.risk_overrides.get(name) or registry.risk_for(name)
        vouches = options.trust_tool_result_values and (
            registry.result_origin_for(name).value == "TRUSTED_TOOL"
        )
        tools[name] = {
            "risk": risk.value.lower(),
            "result_trust": "trusted" if vouches else "untrusted",
        }
    if registry.defaults_result_origin.value == "TRUSTED_TOOL":
        notes.append("results of tools that are not listed are no longer trusted")
    if registry.internal_path_prefixes:
        notes.append("`internal_path_prefixes` has no equal: files count as untrusted")
    return tools


def _decisions(url: str, notes: list[str]) -> list[str]:
    """Every decision of the old audit database, the oldest first, as JSON."""
    from agenttaint_audit.store import AuditStore  # type: ignore[import-not-found]
    from sqlalchemy.engine import make_url  # type: ignore[import-not-found]

    where = make_url(url)
    if where.get_backend_name() == "sqlite":
        if where.database in (None, "", ":memory:"):
            return []
        # Opening it would create an empty one.
        if not Path(where.database).is_file():
            notes.append(f"no old decisions: there is no audit database {where.database}")
            return []
    store = AuditStore(url)
    lines: list[str] = []
    after = None
    while True:
        page, _ = store.query_decisions(limit=1000, order="asc", after=after)
        if not page:
            return lines
        lines += [decision.model_dump_json() for decision in page]
        after = (page[-1].created_at, page[-1].call_id)


def migrate(old: Any, new: Any) -> list[str]:
    """Creates the folder ``new`` from the ``agenttaint.yaml`` ``old``.

    Returns what the operator has to know.
    """
    try:
        from importlib.metadata import version

        from agenttaint_cli.config import (  # type: ignore[import-not-found]
            ConfigError,
            load_config,
        )
        from agenttaint_policy.loader import (  # type: ignore[import-not-found]
            load_gateway_options,
            load_provenance_policy,
        )
        from agenttaint_provenance.trust import (  # type: ignore[import-not-found]
            load_trust_registry,
        )
    except ImportError as error:
        raise MigrationError(
            f"the old package has to be installed here to read its files: {error}"
        ) from error
    if not version("agenttaint").startswith(VERSION):
        raise MigrationError(f"agenttaint {version('agenttaint')} is not version {VERSION}x")

    folder = Path(new)
    if folder.exists():
        raise MigrationError(f"{folder} exists already")
    notes: list[str] = []
    try:
        config = load_config(old)
        if config.warnings:
            raise MigrationError("; ".join(config.warnings))
        if config.policy_file is None or config.trust_registry is None:
            raise MigrationError("the configuration names no policy file or no trust registry")
        policy = load_provenance_policy(config.policy_file)
        options = load_gateway_options(config.policy_file)
        registry = load_trust_registry(config.trust_registry)
    except (ConfigError, OSError, ValueError) as error:
        raise MigrationError(f"cannot read the old configuration: {error}") from error
    settings = {
        "agent_id": config.agent_id,
        "policy": _policy(policy, options, notes),
        "allowlist": _allowlist(options, notes),
        "tools": _tools(registry, options, notes),
        "default_risk": registry.defaults_risk.value.lower(),
    }
    decisions = _decisions(config.database_url, notes)

    gateway = find_program(GATEWAY)
    _run([gateway, "init", str(folder)])
    path = folder / "agenttaint.json"
    path.write_text(json.dumps(json.loads(path.read_text()) | settings, indent=2) + "\n")
    # Starts a gateway without anything to decide, which checks every setting.
    _run([gateway, "evaluate", "--config", str(path)])

    if decisions:
        archive = folder / DECISIONS
        text = "".join(f"{line}\n" for line in decisions).encode()
        with os.fdopen(os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
            out.write(text)
        digest = hashlib.sha256(text).hexdigest()
        notes.append(
            f"{len(decisions)} old decisions are in {archive}, SHA-256 {digest}. They are not in "
            "the new log: nobody signed them when they were made"
        )
    notes.append("held calls, approvals and grants were not taken over")
    if config.backend_command:
        server = shlex.join(config.backend_command)
        notes.append(
            f"start it with: {GATEWAY} proxy --config {shlex.quote(str(path))} -- {server}"
        )
    return notes


def _run(command: list[str]) -> None:
    done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    if done.returncode != 0:
        raise MigrationError(f"the gateway refuses the new configuration: {done.stderr.strip()}")
