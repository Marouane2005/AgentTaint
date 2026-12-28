"""Answers held decisions on a person's behalf."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from typing import Any

from .gateway import GatewayError
from .programs import GATEWAY, find_program


@dataclass(frozen=True)
class Approver:
    """Approves or denies held decisions with the approver's private key.

    Use it in the program a person sits in front of, never in the agent's:
    whoever can read ``key`` can approve anything.
    """

    config: Any
    key: Any
    log_public_key: Any
    #: Recorded with every answer.
    name: str

    def describe(self, decision_id: str) -> str:
        """The action and why it is held, to show before asking."""
        # 1 means: shown, and waiting for an answer.
        return self._approve(decision_id, expected=1)

    def approve(self, decision_id: str, *, minutes: int = 10) -> None:
        """Lets the exact action through once, if it is repeated in time."""
        self._approve(decision_id, "--yes", f"--minutes={minutes}")

    def deny(self, decision_id: str) -> None:
        """Refuses the action for the rest of its session."""
        self._approve(decision_id, "--deny")

    def stop(self, session: str) -> None:
        """Ends a session for good. Whatever its agents still ask for is refused."""
        self._run("stop", session)

    def _approve(self, decision_id: str, *arguments: str, expected: int = 0) -> str:
        log_key = f"--log-public-key={os.fspath(self.log_public_key)}"
        return self._run("approve", decision_id, log_key, *arguments, expected=expected)

    def _run(self, command: str, subject: str, *arguments: str, expected: int = 0) -> str:
        program = [
            find_program(GATEWAY),
            command,
            f"--config={os.fspath(self.config)}",
            f"--key={os.fspath(self.key)}",
            f"--approver={self.name}",
            *arguments,
            "--",
            subject,
        ]
        done = subprocess.run(program, capture_output=True, text=True, check=False)
        if done.returncode != expected:
            raise GatewayError(done.stderr.strip())
        return done.stderr.strip()
