"""Finds the installed AgentTaint programs."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

GATEWAY = "agenttaint-gateway"
SANDBOX = "agenttaint-sandbox"

# In a wheel for one platform, the programs of the same version. Otherwise absent.
BUNDLED = Path(__file__).with_name("bin")


class ProgramNotFound(RuntimeError):
    """An AgentTaint program is not installed. Nothing runs without it."""


def find_program(name: str) -> str:
    """Absolute path of an AgentTaint program.

    ``AGENTTAINT_BIN`` names the directory to look in. Without it, the programs
    that came with this package are used, and ``PATH`` is searched if it has
    none. If the variable is set, nothing else is a fallback: running some other
    version than the one asked for would be a silent change.
    """
    folder = os.environ.get("AGENTTAINT_BIN") or (str(BUNDLED) if BUNDLED.is_dir() else None)
    found = shutil.which(name, path=folder)
    if found is None:
        where = folder or "PATH"
        raise ProgramNotFound(f"{name} is not in {where}; build it with `cargo build --release`")
    return os.path.abspath(found)
