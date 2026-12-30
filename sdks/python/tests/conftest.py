from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
FIXTURES = ROOT / "conformance" / "fixtures"
PRESETS = ("strict", "balanced", "permissive")


def fixture(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def pytest_configure() -> None:
    """Builds the programs under test and points the SDK at them."""
    build = ["cargo", "build", "--quiet", "--locked", "--workspace", "--bins"]
    subprocess.run(build, cwd=ROOT, check=True)
    driver = ["--package=agent-os-gateway", "--example=conformance_driver"]
    subprocess.run(["cargo", "build", "--quiet", "--locked", *driver], cwd=ROOT, check=True)
    target = ROOT / os.environ.get("CARGO_TARGET_DIR", "target")
    os.environ["AGENTTAINT_BIN"] = str(target / "debug")


class Setup:
    """A directory as ``agenttaint-gateway init`` creates it."""

    def __init__(self, folder: Path) -> None:
        from agenttaint_sdk import Approver

        self.folder = folder / "gateway"
        subprocess.run([find_gateway(), "init", self.folder], check=True, capture_output=True)
        self.config = self.folder / "agenttaint.json"
        self.log = self.folder / "audit.log"
        self.approver = Approver(
            self.config, self.folder / "approver.key", self.folder / "log.pub", "mara"
        )

    def change(self, **settings) -> None:
        config = json.loads(self.config.read_text())
        config.update(settings)
        self.config.write_text(json.dumps(config))

    def add_workspace(self, **settings) -> Path:
        root = self.folder / "workspace"
        root.mkdir()
        limits = {
            "memory_bytes": 512 << 20,
            "max_processes": 16,
            "cpu_millis_per_second": 1000,
            "wall_clock_ms": 20_000,
        }
        self.change(workspace={"root": "workspace", "limits": limits, **settings})
        return root

    def add_agents(self, *more: str) -> list:
        """Returns the capability of the agent the operator starts."""
        gateway = find_gateway()
        subprocess.run([gateway, "capability", "init", self.folder], check=True)
        (self.folder / "revoked").mkdir()
        self.change(
            capabilities={"issuer_public_key": "issuer.pub", "revocations_dir": "revoked"},
            agents={"issuer_key": "issuer.key"},
        )
        grant = ["--key", self.folder / "issuer.key", "--agent", "lead", "--session", "s1"]
        for operation in ("ipc_send", "agent_spawn", "file_open", "file_write", "mcp_tool"):
            grant += ["--operation", operation]
        for resource in ("lead", "lead/*", "model.*", f"{self.folder.resolve()}/workspace/*"):
            grant += ["--resource", resource]
        issue = [gateway, "capability", "issue", *grant, "--children", "1", *more]
        done = subprocess.run(issue, check=True, capture_output=True)
        return json.loads(done.stdout)

    def verify(self) -> subprocess.CompletedProcess[str]:
        return verify(self.log, self.folder / "log.pub")


def find_gateway() -> str:
    from agenttaint_sdk import find_program

    return find_program("agenttaint-gateway")


def verify(log: Path, key: Path) -> subprocess.CompletedProcess[str]:
    command = [find_gateway(), "verify", "--public-key", key, log]
    return subprocess.run(command, capture_output=True, text=True, check=False)


@pytest.fixture
def setup(tmp_path: Path) -> Setup:
    return Setup(tmp_path)


@pytest.fixture(scope="session")
def driver():
    """Asks the Rust types and components directly."""
    program = Path(os.environ["AGENTTAINT_BIN"]) / "examples" / "conformance_driver"
    process = subprocess.Popen(
        [program], stdin=subprocess.PIPE, stdout=subprocess.PIPE, encoding="utf-8"
    )

    def ask(**job):
        process.stdin.write(json.dumps(job) + "\n")
        process.stdin.flush()
        return json.loads(process.stdout.readline())

    yield ask
    process.stdin.close()
    process.wait(timeout=10)
    process.stdout.close()
