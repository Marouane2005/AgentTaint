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
        done = self._run(decision_id)
        # 1 means: shown, and waiting for an answer.
        if done.returncode != 1:
            raise GatewayError(done.stderr.strip())
        return done.stderr.strip()

    def approve(self, decision_id: str, *, minutes: int = 10) -> None:
        """Lets the exact action through once, if it is repeated in time."""
        self._answer(decision_id, "--yes", f"--minutes={minutes}")

    def deny(self, decision_id: str) -> None:
        """Refuses the action for the rest of its session."""
        self._answer(decision_id, "--deny")

    def _answer(self, decision_id: str, *arguments: str) -> None:
        done = self._run(decision_id, *arguments)
        if done.returncode != 0:
            raise GatewayError(done.stderr.strip())

    def _run(self, decision_id: str, *arguments: str) -> subprocess.CompletedProcess[str]:
        command = [
            find_program(GATEWAY),
            "approve",
            f"--config={os.fspath(self.config)}",
            f"--key={os.fspath(self.key)}",
            f"--log-public-key={os.fspath(self.log_public_key)}",
            f"--approver={self.name}",
            *arguments,
            "--",
            decision_id,
        ]
        return subprocess.run(command, capture_output=True, text=True, check=False)
