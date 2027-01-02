"""Terminal confirmation UX and out-of-band approval CLI."""

from __future__ import annotations

import re
import textwrap
from collections.abc import Callable
from typing import Any, TextIO

from agenttaint_agent_sdk.confirmation import ConfirmationRecord, ConfirmationService

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]+")


def _plain(text: object) -> str:
    """Terminal-safe text: span excerpts are attacker-controlled, so no escape codes."""
    return " ".join(_CONTROL_RE.sub(" ", str(text)).split())


def format_reason_lines(explanation: str, *, width: int = 100) -> list[str]:
    """The decision reason, one wrapped bullet per traced argument plus the rule.

    The gateway's reason reads ``VERDICT tool: part | part. rule <id>: <text>``.
    """
    text = _plain(explanation)
    head, sep, body = text.partition(": ")
    if not sep or head.split(" ", 1)[0] not in {"BLOCK", "CONFIRM"}:
        return textwrap.wrap(text, width, initial_indent="  ", subsequent_indent="    ") or [""]
    body, rule_sep, rule = body.rpartition(". rule ")
    if not rule_sep:
        body, rule = rule, ""
    lines: list[str] = []
    for part in body.split(" | "):
        lines.extend(textwrap.wrap(part, width, initial_indent="  - ", subsequent_indent="    "))
    if rule:
        lines.extend(
            textwrap.wrap("rule " + rule, width, initial_indent="  ", subsequent_indent="    ")
        )
    return lines


def _target_lines(record: ConfirmationRecord) -> list[str]:
    """The exact destinations being approved, one per line."""
    if not record.targets:
        return []
    lines = ["you are approving:"]
    for name, values in sorted(record.targets.items()):
        lines.extend(f"  {_plain(name)}: {_plain(value)}" for value in values)
    return lines


def format_confirmation_prompt(record: ConfirmationRecord) -> str:
    lines = [
        "=== AgentTaint confirmation required ===",
        f"confirmation_id: {record.confirmation_id}",
        f"tool:            {record.tool}",
        f"agent_id:        {record.agent_id}",
        f"risk_tier:       {record.risk_tier.value}",
        f"policy_id:       {record.policy_id or '(none)'}",
        f"args_hash:       {record.arguments_hash}",
        f"expires_at:      {record.expires_at.isoformat()}",
        *_target_lines(record),
        "why:",
        *format_reason_lines(record.explanation),
        "arguments (redacted):",
    ]
    for key, value in sorted(record.arguments_redacted.items()):
        lines.append(f"  {_plain(key)}: {_plain(value)}")
    lines.append("Approve only if these exact arguments match intent.")
    lines.append("Approve? [y/N]")
    return "\n".join(lines)


def interactive_confirm(
    service: ConfirmationService,
    record: ConfirmationRecord,
    *,
    input_fn: Callable[[str], str] = input,
    print_fn: Callable[[str], None] = print,
    stream: TextIO | None = None,
) -> ConfirmationRecord:
    """Prompt a human; approval is bound and single-use via ConfirmationService."""
    prompt = format_confirmation_prompt(record)
    if stream is not None:
        stream.write(prompt + "\n")
        stream.flush()
    else:
        print_fn(prompt)
    answer = input_fn("> ").strip().casefold()
    if answer in {"y", "yes"}:
        return service.approve(record.confirmation_id)
    return service.deny(record.confirmation_id)


# --- Out-of-band approval CLI ------------------------------------------------
#
# Approvals must come from a channel the agent cannot reach. The MCP proxy no
# longer exposes any approval tool; a human operator runs this CLI against the
# proxy's security database instead:
#
#   export AGENTTAINT_CONFIRM_SECRET=...      # same secret as the proxy
#   export AGENTTAINT_SECURITY_DB_URL=sqlite+pysqlite:////path/to/security.db
#   python3 -m agenttaint_agent_sdk.confirm_cli list
#   python3 -m agenttaint_agent_sdk.confirm_cli approve <confirmation_id>
#
# Approving prints a single-use approval token. The human relays it to the agent, which
# retries the exact call with ``_agenttaint.confirmation_id`` and
# ``_agenttaint.approval_token``. A confirmation id alone never authorizes execution.


def _build_service(database_url: str | None) -> Any:
    import os

    from agenttaint_core.config import resolve_confirm_secret

    from agenttaint_agent_sdk.persistence import DurableConfirmationService

    url = (database_url or os.environ.get("AGENTTAINT_SECURITY_DB_URL", "")).strip()
    if not url:
        raise SystemExit(
            "Set AGENTTAINT_SECURITY_DB_URL (or --database-url) to the proxy's security DB."
        )
    return DurableConfirmationService(secret=resolve_confirm_secret(), database_url=url)


def main(argv: list[str] | None = None) -> int:
    import argparse

    from agenttaint_core.config import ConfigurationError

    parser = argparse.ArgumentParser(
        prog="agenttaint-confirm",
        description="Review and approve AgentTaint confirmations out-of-band.",
    )
    parser.add_argument("--database-url", default=None)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="List pending confirmations")
    for name in ("show", "approve", "deny"):
        cmd = sub.add_parser(name)
        cmd.add_argument("confirmation_id")
        if name == "approve":
            cmd.add_argument(
                "--yes", action="store_true", help="Approve without the interactive prompt"
            )
    args = parser.parse_args(argv)

    try:
        service = _build_service(args.database_url)
    except ConfigurationError as exc:
        print(f"error: {exc}")
        return 2

    if args.command == "list":
        pending = service.list_by_status()
        if not pending:
            print("No pending confirmations.")
        for rec in pending:
            print(
                f"{rec.confirmation_id}  {rec.tool}  agent={rec.agent_id}  "
                f"risk={rec.risk_tier.value}  expires={rec.expires_at.isoformat()}"
            )
        return 0

    record = service.get(args.confirmation_id)
    if record is None:
        print("error: unknown confirmation_id")
        return 1
    if args.command == "show":
        print(format_confirmation_prompt(record).rsplit("\n", 1)[0])
        print(f"status:          {record.status.value}")
        return 0
    try:
        if args.command == "deny":
            service.deny(args.confirmation_id)
            print(f"DENIED {args.confirmation_id}")
            return 0
        if not args.yes:
            print(format_confirmation_prompt(record))
            if input("> ").strip().casefold() not in {"y", "yes"}:
                service.deny(args.confirmation_id)
                print(f"DENIED {args.confirmation_id}")
                return 0
        approved = service.approve(args.confirmation_id)
    except Exception as exc:  # noqa: BLE001 - surface binder errors to the operator
        print(f"error: {exc}")
        return 1
    print(f"APPROVED {args.confirmation_id} (single use, bound to tool/arguments/agent)")
    print(f"approval_token: {approved.approval_token}")
    print(
        "Give this token to the agent: retry the exact same call with "
        '_agenttaint = {"confirmation_id": "<id>", "approval_token": "<token>"}.'
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
