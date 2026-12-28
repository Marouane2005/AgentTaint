"""Finds the installed AgentTaint programs."""

from __future__ import annotations

import os
import shutil

GATEWAY = "agenttaint-gateway"
SANDBOX = "agenttaint-sandbox"


class ProgramNotFound(RuntimeError):
    """An AgentTaint program is not installed. Nothing runs without it."""


def find_program(name: str) -> str:
    """Absolute path of an AgentTaint program.

    ``AGENTTAINT_BIN`` names the directory to look in; without it, ``PATH`` is
    searched. If the variable is set, ``PATH`` is not a fallback: running some
    other version than the one asked for would be a silent change.
    """
    folder = os.environ.get("AGENTTAINT_BIN")
    found = shutil.which(name, path=folder) if folder else shutil.which(name)
    if found is None:
        where = folder or "PATH"
        raise ProgramNotFound(f"{name} is not in {where}; build it with `cargo build --release`")
    return os.path.abspath(found)
