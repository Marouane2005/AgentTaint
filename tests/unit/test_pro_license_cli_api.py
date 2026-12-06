"""License CLI commands and the API status endpoint / require_pro dependency."""

from __future__ import annotations

import base64
import io
import json
import os
import re
import stat
import time
import urllib.error
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from agenttaint_api import license as api_license
from agenttaint_api.app import app
from agenttaint_cli import license_cmd
from agenttaint_cli.main import main
from agenttaint_pro import issue_key, license_path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

_ENV = (
    "AGENTTAINT_LICENSE_KEY",
    "AGENTTAINT_LICENSE_PUBLIC_KEY",
    "AGENTTAINT_LICENSE_SERVER",
    "AGENTTAINT_DEMO_MODE",
)


@pytest.fixture
def private() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture(autouse=True)
def _env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, private: Ed25519PrivateKey
) -> Iterator[None]:
    for name in _ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    raw = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    monkeypatch.setenv("AGENTTAINT_LICENSE_PUBLIC_KEY", base64.b64encode(raw).decode())
    yield


def _key(private: Ed25519PrivateKey, **kw: Any) -> str:
    args: dict[str, Any] = {
        "sub": "cust",
        "exp": int(time.time()) + 20 * 86400,
        "private_key": private,
    }
    args.update(kw)
    return issue_key(**args)


# --- CLI ---------------------------------------------------------------------


def test_status_without_license(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["license", "status"]) == 0
    assert "No license found" in capsys.readouterr().out


def test_activate_writes_private_file_and_status_hides_key(
    private: Ed25519PrivateKey, capsys: pytest.CaptureFixture[str]
) -> None:
    key = _key(private, features=["history", "reports"])
    assert main(["license", "activate", key]) == 0
    path = license_path()
    assert path.read_text().strip() == key
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    capsys.readouterr()

    assert main(["license", "status"]) == 0
    out = capsys.readouterr().out
    assert "pro" in out and "history, reports" in out and "Days left:" in out
    assert key not in out and key.split(".")[1] not in out


def test_activate_tightens_permissions_of_existing_file(private: Ed25519PrivateKey) -> None:
    path = license_path()
    path.parent.mkdir(parents=True)
    path.write_text("old")
    path.chmod(0o644)
    assert main(["license", "activate", _key(private)]) == 0
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_activate_rejects_bad_key_and_writes_nothing(
    private: Ed25519PrivateKey, capsys: pytest.CaptureFixture[str]
) -> None:
    other = Ed25519PrivateKey.generate()
    assert main(["license", "activate", _key(other)]) == 1
    assert main(["license", "activate", "nonsense"]) == 1
    assert not license_path().exists()
    assert "rejected" in capsys.readouterr().err


def test_status_reports_expired(
    private: Ed25519PrivateKey, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTTAINT_LICENSE_KEY", _key(private, iat=1, exp=int(time.time()) - 10))
    assert main(["license", "status"]) == 1
    assert "expired" in capsys.readouterr().out


def test_deactivate(private: Ed25519PrivateKey, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["license", "deactivate"]) == 0
    assert "No license key file" in capsys.readouterr().out
    main(["license", "activate", _key(private)])
    assert main(["license", "deactivate"]) == 0
    assert not license_path().exists()


def test_refresh_requires_server(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["license", "refresh"]) == 1
    assert "AGENTTAINT_LICENSE_SERVER" in capsys.readouterr().err


def test_refresh_posts_lid_and_key_and_stores_new_key(
    private: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = _key(private, lid="lic_r1", exp=int(time.time()) + 86400)
    main(["license", "activate", old])
    new = _key(private, lid="lic_r1", exp=int(time.time()) + 40 * 86400)
    monkeypatch.setenv("AGENTTAINT_LICENSE_SERVER", "https://lic.example.test/")
    seen: dict[str, Any] = {}

    class _Resp(io.BytesIO):
        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

    def fake_urlopen(request: Any, timeout: float) -> _Resp:
        seen["url"] = request.full_url
        seen["method"] = request.get_method()
        seen["body"] = json.loads(request.data)
        seen["timeout"] = timeout
        return _Resp(json.dumps({"key": new}).encode())

    monkeypatch.setattr(license_cmd.urllib.request, "urlopen", fake_urlopen)
    assert main(["license", "refresh"]) == 0
    assert seen["url"] == "https://lic.example.test/api/v1/billing/license/refresh"
    assert seen["method"] == "POST"
    assert seen["body"] == {"lid": "lic_r1", "key": old}
    assert seen["timeout"] == 10
    assert license_path().read_text().strip() == new


@pytest.mark.parametrize(
    ("error", "needle"),
    [
        (urllib.error.HTTPError("u", 410, "gone", {}, None), "no longer active"),  # type: ignore[arg-type]
        (urllib.error.URLError("down"), "could not reach"),
        (TimeoutError("slow"), "could not reach"),
    ],
)
def test_refresh_failures_are_reported_not_raised(
    private: Ed25519PrivateKey,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    error: Exception,
    needle: str,
) -> None:
    main(["license", "activate", _key(private)])
    before = license_path().read_text()
    monkeypatch.setenv("AGENTTAINT_LICENSE_SERVER", "https://lic.example.test")

    def fail(*_a: object, **_k: object) -> None:
        raise error

    monkeypatch.setattr(license_cmd.urllib.request, "urlopen", fail)
    assert main(["license", "refresh"]) == 1
    assert needle in capsys.readouterr().err
    assert license_path().read_text() == before


def test_free_cli_works_without_license(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["version"]) == 0
    assert "agenttaint" in capsys.readouterr().out


# --- API ---------------------------------------------------------------------


def test_api_license_inactive_without_key() -> None:
    body = TestClient(app).get("/api/v1/license").json()
    assert body["active"] is False
    assert body["reason"] == "no_license"
    assert body["features"] == []


def test_api_license_active_never_echoes_key(
    private: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = _key(private, features=["history"])
    monkeypatch.setenv("AGENTTAINT_LICENSE_KEY", key)
    response = TestClient(app).get("/api/v1/license")
    body = response.json()
    assert body["active"] is True
    assert body["plan"] == "pro"
    assert body["features"] == ["history"]
    assert body["days_left"] >= 19
    assert body["expires_at"].endswith("+00:00")
    assert body["reason"] is None
    assert key not in response.text and key.split(".")[2] not in response.text


def test_api_license_reports_expired_reason(
    private: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTTAINT_LICENSE_KEY", _key(private, iat=1, exp=int(time.time()) - 1))
    body = TestClient(app).get("/api/v1/license").json()
    assert body["active"] is False and body["reason"] == "expired"


def _gated_client() -> TestClient:
    gated = FastAPI()
    gated.add_exception_handler(api_license.ProRequired, api_license.pro_required_handler)

    @gated.get("/gated")
    def gated_route(_: None = Depends(api_license.require_pro("history"))) -> dict[str, bool]:
        return {"ok": True}

    return TestClient(gated)


def test_require_pro_returns_402_without_license() -> None:
    response = _gated_client().get("/gated")
    assert response.status_code == 402
    assert response.json() == {"error": "pro_required", "feature": "history"}


def test_require_pro_allows_licensed_feature_only(
    private: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTTAINT_LICENSE_KEY", _key(private, features=["reports"]))
    assert _gated_client().get("/gated").status_code == 402
    monkeypatch.setenv("AGENTTAINT_LICENSE_KEY", _key(private, features=["history"]))
    assert _gated_client().get("/gated").status_code == 200


def test_app_registers_pro_required_handler() -> None:
    assert api_license.ProRequired in app.exception_handlers


def test_demo_mode_reports_preview_and_reads_no_key(
    private: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTTAINT_DEMO_MODE", "1")
    monkeypatch.setenv("AGENTTAINT_LICENSE_KEY", _key(private))

    def forbidden(*_a: object, **_k: object) -> None:
        raise AssertionError("license key read in demo mode")

    monkeypatch.setattr(api_license, "load_license", forbidden)
    assert api_license.license_status() == {"active": False, "demo_preview": True}
    assert _gated_client().get("/gated").status_code == 402
    assert os.environ["AGENTTAINT_DEMO_MODE"] == "1"


def test_enforcement_packages_do_not_import_license() -> None:
    root = Path(__file__).resolve().parents[2] / "packages"
    for package in ("mcp_proxy", "policy", "core", "provenance", "risk", "agent_sdk", "audit"):
        for source in (root / package / "src").rglob("*.py"):
            text = source.read_text(encoding="utf-8")
            assert not re.search(r"agenttaint_pro\b", text), source
            assert "agenttaint_api.license" not in text, source
