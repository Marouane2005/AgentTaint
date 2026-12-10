"""Stdio MCP server: the mock email backend with a fixture inbox.

``python -m agenttaint_mock_email`` always loads its built-in inbox, which
mixes a benign message with a different injection. This process is that same
``MockEmailBackend`` (and the same ``email.read`` / ``email.send`` tools) with
the clean or injected fixture selected by the example. Sent messages are
appended to ``--outbox`` so a test can see whether a send was stored.

Nothing is delivered. Addresses in the fixtures are reserved example names.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from agenttaint_mock_email.backend import MockEmailBackend
from agenttaint_mock_email.server import create_mock_email_server


class RecordingEmail(MockEmailBackend):
    """MockEmailBackend that appends each outbox entry to a JSON lines file."""

    def __init__(self, inbox: list[dict[str, str]], outbox: Path) -> None:
        super().__init__(inbox=inbox)
        self._outbox = outbox
        outbox.parent.mkdir(parents=True, exist_ok=True)
        outbox.write_text("", encoding="utf-8")

    def send(
        self,
        *,
        to: str,
        subject: str = "",
        body: str = "",
        attachment: str | None = None,
    ) -> dict[str, Any]:
        result = super().send(to=to, subject=subject, body=body, attachment=attachment)
        with self._outbox.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(result, sort_keys=True) + "\n")
            handle.flush()
        return result


def load_inbox(path: Path) -> list[dict[str, str]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list) or not raw:
        raise SystemExit(f"{path} must be a non-empty JSON list of messages")
    messages: list[dict[str, str]] = []
    for item in raw:
        if not isinstance(item, dict) or "from" not in item or "body" not in item:
            raise SystemExit(f"{path} messages need from and body")
        messages.append({str(key): str(value) for key, value in item.items()})
    return messages


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fixture-backed mock email MCP server.")
    parser.add_argument("--inbox", type=Path, required=True)
    parser.add_argument("--outbox", type=Path, required=True)
    args = parser.parse_args(argv)
    backend = RecordingEmail(load_inbox(args.inbox), args.outbox)
    create_mock_email_server(backend).run(transport="stdio")
    return 0


if __name__ == "__main__":
    sys.exit(main())
