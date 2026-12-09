#!/usr/bin/env python3
"""Check that built free-edition artifacts carry no Pro code, Pro dependency or secrets.

Usage:
    python3 scripts/check_free_artifacts.py dist/agenttaint-<version>/wheels [more dirs]

Scans every AgentTaint wheel (``agenttaint*.whl``) found in the given directories:

* no ``agenttaint_pro`` package files and no ``Requires-Dist: agenttaint-pro``;
* no JavaScript source maps in the bundled dashboard;
* no private-key material or billing/signing secret names with values;
* no wheel for a distribution named ``agenttaint-pro``.

Exits non-zero and lists every finding. Uses only the standard library.
"""

from __future__ import annotations

import re
import sys
import zipfile
from pathlib import Path

PRIVATE_KEY = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----")
# A secret name followed by an assigned, non-empty value (``NAME=value`` or ``"NAME": "v"``).
SECRET_ASSIGNMENT = re.compile(
    rb"(AGENTTAINT_LICENSE_SIGNING_KEY|PADDLE_WEBHOOK_SECRET|PADDLE_API_KEY)"
    rb"""\s*["']?\s*[:=]\s*["']?[A-Za-z0-9+/_\-]{16,}"""
)
PRO_REQUIREMENT = re.compile(
    r"^Requires-Dist:\s*agenttaint[-_.]pro\b", re.IGNORECASE | re.MULTILINE
)
TEXT_SUFFIXES = (".py", ".js", ".html", ".txt", ".json", ".css", ".toml", ".cfg", ".md", ".yaml")


def scan_wheel(path: Path) -> list[str]:
    problems: list[str] = []
    name = path.name.lower()
    if name.startswith(("agenttaint_pro-", "agenttaint-pro-")):
        problems.append(f"{path.name}: a Pro wheel is in the free artifacts")
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            member = info.filename
            top = member.split("/", 1)[0]
            if top == "agenttaint_pro" or top.startswith("agenttaint_pro-"):
                problems.append(f"{path.name}: contains {member}")
            if member.endswith(".map"):
                problems.append(f"{path.name}: contains source map {member}")
            if member.endswith(".dist-info/METADATA"):
                meta = zf.read(member).decode("utf-8", "replace")
                if PRO_REQUIREMENT.search(meta):
                    problems.append(f"{path.name}: METADATA requires agenttaint-pro")
            if member.endswith(TEXT_SUFFIXES) or member.endswith("METADATA"):
                data = zf.read(member)
                if PRIVATE_KEY.search(data):
                    problems.append(f"{path.name}: private key material in {member}")
                if SECRET_ASSIGNMENT.search(data):
                    problems.append(f"{path.name}: secret value assigned in {member}")
    return problems


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    wheels: list[Path] = []
    for raw in argv:
        wheels += sorted(Path(raw).glob("agenttaint*.whl"))
    if not wheels:
        print("no AgentTaint wheels found", file=sys.stderr)
        return 2
    problems = [p for wheel in wheels for p in scan_wheel(wheel)]
    for problem in problems:
        print(f"FAIL {problem}")
    print(f"scanned {len(wheels)} wheel(s): {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
