"""Puts the programs into the wheel, if there are some to put in."""

import os
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

# What the SDK starts, and what these need next to them.
PROGRAMS = ("agenttaint-gateway", "agenttaint-sandbox", "agenttaint-sh", "agenttaint-verify")


class Programs(BuildHookInterface):
    """``AGENTTAINT_PROGRAMS`` names an unpacked release archive, and
    ``AGENTTAINT_PLATFORM`` the platform tag its programs are for. Without them,
    the wheel is for every platform and has no programs."""

    def initialize(self, version, build_data):
        folder = os.environ.get("AGENTTAINT_PROGRAMS")
        if self.target_name != "wheel" or version != "standard" or not folder:
            return
        release = Path(folder)
        files = {str(release / "bin" / name): f"agenttaint_sdk/bin/{name}" for name in PROGRAMS}
        files[str(release / "THIRD-PARTY-LICENSES")] = "agenttaint_sdk/bin/THIRD-PARTY-LICENSES"
        build_data["force_include"].update(files)
        build_data["pure_python"] = False
        build_data["tag"] = f"py3-none-{os.environ['AGENTTAINT_PLATFORM']}"
