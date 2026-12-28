"""Runs programs in the process sandbox. Linux only."""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import tempfile
from collections.abc import Iterator
from typing import Any

from .contracts import SandboxSpec
from .programs import SANDBOX, find_program

#: Exit codes of the sandbox itself.
TIMED_OUT = 124
NOT_RUN = 125


class SandboxUnavailable(RuntimeError):
    """This host cannot enforce the spec, so the program was not run."""


@contextlib.contextmanager
def _spec_file(spec: SandboxSpec) -> Iterator[str]:
    descriptor, path = tempfile.mkstemp(prefix="agenttaint-", suffix=".json")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            json.dump(spec.to_json(), file)
        yield path
    finally:
        os.unlink(path)


@contextlib.contextmanager
def sandbox_command(spec: SandboxSpec) -> Iterator[list[str]]:
    """The command that runs ``spec.command`` in the sandbox.

    For programs someone else starts, such as an MCP server started by its
    client. Start it inside the ``with`` block.
    """
    with _spec_file(spec) as path:
        yield [find_program(SANDBOX), "run", f"--spec={path}"]


def check_sandbox(spec: SandboxSpec) -> None:
    """Raises :class:`SandboxUnavailable` if this host cannot enforce ``spec``."""
    with _spec_file(spec) as path:
        command = [find_program(SANDBOX), "check", f"--spec={path}"]
        done = subprocess.run(command, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise SandboxUnavailable(done.stderr.strip())


def run_sandboxed(spec: SandboxSpec, **options: Any) -> subprocess.CompletedProcess[Any]:
    """Like ``subprocess.run``, for the command in ``spec``.

    The exit code is 124 after a timeout and 137 if the program was killed.
    ``options`` apply to the launcher: use ``spec`` for the program's directory
    and environment.
    """
    check_sandbox(spec)
    with sandbox_command(spec) as command:
        return subprocess.run(command, check=False, **options)
