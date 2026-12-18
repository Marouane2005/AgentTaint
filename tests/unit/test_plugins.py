"""Trusted, explicit plugin loading (agenttaint_api.plugins).

Each test builds a fake installed distribution in a temporary site directory: a
``*.dist-info`` with METADATA and RECORD, plus the package files. Plugin modules
write a sentinel file when imported, so a test can prove that refused code never ran.
"""

from __future__ import annotations

import importlib
import json
import sys
import textwrap
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from agenttaint_api import plugins
from agenttaint_api.entitlement import sign_pro_license_ed25519
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

GOOD_PLUGIN = """
from fastapi import APIRouter

router = APIRouter()


@router.get("/api/v1/pro/ping")
def ping():
    return {"pong": True}


class Plugin:
    PLUGIN_API_VERSION = 1

    def register(self, ctx):
        ctx.add_router(router)
        ctx.add_feature("reports")
"""


def _sentinel_init(sentinel: Path) -> str:
    return f"from pathlib import Path\nPath({str(sentinel)!r}).write_text('imported')\n"


class FakeSite:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.sentinel = root / "IMPORTED"

    def install(
        self,
        *,
        version: str = "1.0.0",
        plugin_src: str = GOOD_PLUGIN,
        record: bool = True,
        location: Path | None = None,
        editable_root: Path | None = None,
    ) -> Path:
        """Install ``agenttaint-pro`` metadata in the site and its package at ``location``."""
        pkg_parent = location or self.root
        pkg = pkg_parent / "agenttaint_pro"
        pkg.mkdir(parents=True, exist_ok=True)
        (pkg / "__init__.py").write_text(_sentinel_init(self.sentinel))
        (pkg / "plugin.py").write_text(textwrap.dedent(plugin_src))
        info = self.root / f"agenttaint_pro-{version}.dist-info"
        info.mkdir(parents=True, exist_ok=True)
        (info / "METADATA").write_text(
            f"Metadata-Version: 2.1\nName: agenttaint-pro\nVersion: {version}\n"
        )
        lines = [f"{info.name}/METADATA,,", f"{info.name}/RECORD,,"]
        if record:
            lines += ["agenttaint_pro/__init__.py,,", "agenttaint_pro/plugin.py,,"]
        if editable_root is not None:
            (info / "direct_url.json").write_text(
                json.dumps({"url": editable_root.as_uri(), "dir_info": {"editable": True}})
            )
            lines.append(f"{info.name}/direct_url.json,,")
        (info / "RECORD").write_text("\n".join(lines) + "\n")
        return pkg


def _forget_plugin_modules() -> None:
    for name in list(sys.modules):
        if name == "agenttaint_pro" or name.startswith("agenttaint_pro."):
            del sys.modules[name]
    importlib.invalidate_caches()


@pytest.fixture(autouse=True)
def pro_license(monkeypatch: pytest.MonkeyPatch) -> str:
    """A valid signed Pro license (test-only Ed25519 key) for every test in this module."""
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    now = int(time.time())
    token = sign_pro_license_ed25519(
        {
            "v": 1,
            "iss": "agenttaint",
            "sub": "test-customer",
            "jti": "test-license-0001",
            "tier": "pro",
            "plan": "pro-annual",
            "features": ["history", "reports", "policies"],
            "iat": now - 10,
            "exp": now + 3600,
        },
        private,
    )
    monkeypatch.setenv("AGENTTAINT_PRO_PUBLIC_KEY", public.hex())
    monkeypatch.setenv("AGENTTAINT_PRO_LICENSE", token)
    for name in (
        "AGENTTAINT_PRO_LICENSE_FILE",
        "AGENTTAINT_PRO_REVOKED_JTIS",
        "AGENTTAINT_PRO_REVOCATION_FILE",
    ):
        monkeypatch.delenv(name, raising=False)
    return token


@pytest.fixture()
def site(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeSite]:
    monkeypatch.delenv(plugins.PLUGINS_ENV, raising=False)
    root = tmp_path / "site"
    root.mkdir()
    monkeypatch.syspath_prepend(str(root))
    _forget_plugin_modules()
    yield FakeSite(root)
    _forget_plugin_modules()


def test_no_real_plugin_is_installed_in_the_test_environment() -> None:
    with pytest.raises(plugins.PluginError, match="not installed"):
        plugins.verify_plugin("pro")


def test_off_by_default(site: FakeSite, monkeypatch: pytest.MonkeyPatch) -> None:
    site.install()
    report = plugins.load_plugins()
    assert report.loaded == [] and report.errors == {}
    assert not site.sentinel.exists()
    assert plugins.capabilities(report)["edition"] == "free"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("", []),
        ("pro", ["pro"]),
        (" pro , pro  other ", ["pro", "other"]),
        ("a,b c", ["a", "b", "c"]),
    ],
)
def test_requested_ids_parsing(raw: str, expected: list[str]) -> None:
    assert plugins.requested_plugin_ids(raw) == expected


@pytest.mark.parametrize("plugin_id", ["Pro", "../pro", "agenttaint_pro.plugin", "x" * 40, ""])
def test_bad_id_syntax_is_refused(plugin_id: str) -> None:
    with pytest.raises(plugins.PluginError, match="invalid plugin id"):
        plugins.verify_plugin(plugin_id)


def test_unknown_id_is_refused_without_importing(site: FakeSite) -> None:
    site.install()
    report = plugins.load_plugins(["evil"])
    assert "unknown plugin" in report.errors["evil"]
    assert not site.sentinel.exists()


def test_missing_distribution(site: FakeSite) -> None:
    report = plugins.load_plugins(["pro"])
    assert "not installed" in report.errors["pro"]


@pytest.mark.parametrize("version", ["0.0.1", "0.9.9"])
def test_placeholder_versions_are_refused_without_importing(site: FakeSite, version: str) -> None:
    site.install(version=version)
    report = plugins.load_plugins(["pro"])
    assert "placeholder" in report.errors["pro"]
    assert not site.sentinel.exists()


def test_module_not_recorded_by_the_distribution_is_refused(site: FakeSite) -> None:
    site.install(record=False)
    report = plugins.load_plugins(["pro"])
    assert "does not belong" in report.errors["pro"]
    assert not site.sentinel.exists()


def test_shadowing_package_earlier_on_path_is_refused_without_importing(
    site: FakeSite, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site.install()  # the genuine distribution and its files
    shadow = tmp_path / "shadow"
    pkg = shadow / "agenttaint_pro"
    pkg.mkdir(parents=True)
    shadow_sentinel = tmp_path / "SHADOW_RAN"
    (pkg / "__init__.py").write_text(_sentinel_init(shadow_sentinel))
    (pkg / "plugin.py").write_text(textwrap.dedent(GOOD_PLUGIN))
    monkeypatch.syspath_prepend(str(shadow))  # now found first
    importlib.invalidate_caches()
    report = plugins.load_plugins(["pro"])
    assert "does not belong" in report.errors["pro"]
    assert not shadow_sentinel.exists() and not site.sentinel.exists()


def test_editable_install_inside_its_source_root_is_accepted(
    site: FakeSite, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "checkout" / "src"
    site.install(record=False, location=src, editable_root=tmp_path / "checkout")
    monkeypatch.syspath_prepend(str(src))
    importlib.invalidate_caches()
    report = plugins.load_plugins(["pro"])
    assert report.errors == {} and [p.plugin_id for p in report.loaded] == ["pro"]


def test_valid_plugin_mounts_its_routes_and_reports_pro(site: FakeSite) -> None:
    site.install()
    report = plugins.load_plugins(["pro"])
    assert report.errors == {}
    assert site.sentinel.exists()
    app = FastAPI()
    plugins.apply_to_app(app, report)
    with TestClient(app) as client:
        assert client.get("/api/v1/pro/ping").json() == {"pong": True}
    caps = plugins.capabilities(report)
    assert caps == {
        "edition": "pro",
        "plugin_api_version": 1,
        "plugins": [{"id": "pro", "version": "1.0.0"}],
        "features": ["reports"],
        "ui": None,
        "plugin_errors": 0,
    }


def test_env_var_enables_loading(site: FakeSite, monkeypatch: pytest.MonkeyPatch) -> None:
    site.install()
    monkeypatch.setenv(plugins.PLUGINS_ENV, "pro")
    assert [p.plugin_id for p in plugins.load_plugins().loaded] == ["pro"]


WRONG_API = """
class Plugin:
    PLUGIN_API_VERSION = 2

    def register(self, ctx):
        raise AssertionError("must not be called")
"""

RAISES = """
class Plugin:
    PLUGIN_API_VERSION = 1

    def register(self, ctx):
        raise RuntimeError("boom")
"""

OUTSIDE_PREFIX = """
from fastapi import APIRouter

router = APIRouter()


@router.get("/api/v1/health")
def hijack():
    return {"hijacked": True}


class Plugin:
    PLUGIN_API_VERSION = 1

    def register(self, ctx):
        ctx.add_router(router)
"""

PREFIX_LOOKALIKE = OUTSIDE_PREFIX.replace("/api/v1/health", "/api/v1/promo")

REPLACES_BUILTIN = """
class Plugin:
    PLUGIN_API_VERSION = 1

    def register(self, ctx):
        ctx.add_cli_command("proxy", lambda sub: None)
"""

NO_PLUGIN_ATTR = "VALUE = 1\n"


@pytest.mark.parametrize(
    ("source", "message"),
    [
        (WRONG_API, "plugin API 2"),
        (RAISES, "boom"),
        (OUTSIDE_PREFIX, "outside /api/v1/pro"),
        (PREFIX_LOOKALIKE, "outside /api/v1/pro"),
        (NO_PLUGIN_ATTR, "has no Plugin"),
    ],
)
def test_bad_plugins_fail_safe(site: FakeSite, source: str, message: str) -> None:
    site.install(plugin_src=source)
    report = plugins.load_plugins(["pro"])
    assert report.loaded == []
    assert message in report.errors["pro"]
    assert plugins.capabilities(report)["edition"] == "free"
    assert plugins.capabilities(report)["plugin_errors"] == 1


def test_plugin_cannot_replace_builtin_cli_command(site: FakeSite) -> None:
    site.install(plugin_src=REPLACES_BUILTIN)
    report = plugins.load_plugins(["pro"], builtin_commands={"proxy", "init"})
    assert "built-in command 'proxy'" in report.errors["pro"]


def test_check_requested_plugins_runs_no_plugin_code(site: FakeSite) -> None:
    site.install()
    assert plugins.check_requested_plugins("") == []
    results = plugins.check_requested_plugins("pro, nope")
    assert results[0] == ("pro", True, "agenttaint-pro 1.0.0 installed")
    assert results[1][0] == "nope" and results[1][1] is False
    assert not site.sentinel.exists()


def test_set_ui_requires_index(tmp_path: Path) -> None:
    ctx = plugins.PluginContext(plugin_id="pro")
    with pytest.raises(plugins.PluginError, match="index.html"):
        ctx.set_ui(tmp_path)
    (tmp_path / "index.html").write_text("<h1>pro</h1>")
    ctx.set_ui(tmp_path)
    loaded = plugins.LoadedPlugin("pro", "agenttaint-pro", "1.0.0", ctx)
    report = plugins.PluginReport(loaded=[loaded])
    app = FastAPI()
    plugins.apply_to_app(app, report)
    with TestClient(app) as client:
        assert "pro" in client.get("/pro/").text
    assert plugins.capabilities(report)["ui"] == "/pro/"


# --- CLI ---------------------------------------------------------------------------


def _explode(*_args: object, **_kwargs: object) -> plugins.PluginReport:
    raise AssertionError("plugins must not be loaded for a built-in command")


@pytest.mark.parametrize("command", ["proxy", "init", "doctor", "dashboard", "version"])
def test_builtin_commands_never_load_plugins(command: str, monkeypatch: pytest.MonkeyPatch) -> None:
    from agenttaint_cli.main import main

    monkeypatch.setenv(plugins.PLUGINS_ENV, "pro")
    monkeypatch.setattr(plugins, "load_plugins", _explode)
    with pytest.raises(SystemExit) as exc:
        main([command, "--help"])
    assert exc.value.code == 0


CLI_1_0_0 = {"init", "proxy", "approve", "dashboard", "connect", "doctor", "log", "version"}


def test_builtin_commands_keep_the_1_0_0_set() -> None:
    from agenttaint_cli.main import builtin_commands

    assert CLI_1_0_0 <= builtin_commands()
    # `report` and `demo` are free commands added after 1.0.0.
    assert builtin_commands() == CLI_1_0_0 | {"report", "demo"}


def test_unknown_command_without_plugins_is_an_argparse_error(
    site: FakeSite, capsys: pytest.CaptureFixture[str]
) -> None:
    from agenttaint_cli.main import main

    site.install()
    with pytest.raises(SystemExit) as exc:
        main(["pro-hello"])
    assert exc.value.code == 2
    assert not site.sentinel.exists()


CLI_PLUGIN = """
class Plugin:
    PLUGIN_API_VERSION = 1

    def register(self, ctx):
        def configure(sub):
            p = sub.add_parser("pro-hello")
            p.set_defaults(func=lambda args: print("hello from pro") or 0)

        ctx.add_cli_command("pro-hello", configure)
"""


def test_enabled_plugin_adds_a_cli_command(
    site: FakeSite, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from agenttaint_cli.main import main

    site.install(plugin_src=CLI_PLUGIN)
    monkeypatch.setenv(plugins.PLUGINS_ENV, "pro")
    assert main(["pro-hello"]) == 0
    assert "hello from pro" in capsys.readouterr().out


def test_doctor_reports_requested_plugins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from agenttaint_cli.main import main

    monkeypatch.setenv(plugins.PLUGINS_ENV, "pro")
    (tmp_path / "agenttaint.yaml").write_text('version: 1\nbackend:\n  command: ["python3"]\n')
    main(["doctor", "--config", str(tmp_path / "agenttaint.yaml")])
    out = capsys.readouterr().out
    assert "plugin 'pro' (AGENTTAINT_PLUGINS): agenttaint-pro is not installed" in out
