"""Control plane: bundled UI serving, security headers, live proxy database."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient


def test_ui_directory_requires_index(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agenttaint_api import app as appmod

    monkeypatch.setenv("AGENTTAINT_UI_DIR", str(tmp_path))
    assert appmod.ui_directory() is None
    (tmp_path / "index.html").write_text("<html>ok</html>")
    assert appmod.ui_directory() == tmp_path


def test_security_headers_on_api(monkeypatch: pytest.MonkeyPatch) -> None:
    from agenttaint_api.app import app

    monkeypatch.delenv("AGENTTAINT_DEMO_MODE", raising=False)
    res = TestClient(app).get("/api/v1/health")
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["referrer-policy"] == "no-referrer"
    assert res.headers["x-frame-options"] == "DENY"
    assert "content-security-policy" not in res.headers
    root = TestClient(app).get("/", follow_redirects=False)
    assert "Loading the live comparison" not in root.text


def test_live_state_reads_proxy_database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agenttaint_api import state

    url = f"sqlite+pysqlite:///{tmp_path / 'shared.db'}"
    monkeypatch.setenv("AGENTTAINT_DATABASE_URL", url)
    assert state.live_database_url() == url
    live = state.create_live_state(url)
    assert live.session.mode == "live"
    assert live.overview()["decisions"]["total"] == 0


def test_memory_database_is_not_live(monkeypatch: pytest.MonkeyPatch) -> None:
    from agenttaint_api import state

    monkeypatch.setenv("AGENTTAINT_DATABASE_URL", "sqlite+pysqlite:///:memory:")
    assert state.live_database_url() == ""


def test_demo_seed_refused_when_live(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agenttaint_api.app import app

    monkeypatch.delenv("AGENTTAINT_DASHBOARD_TOKEN", raising=False)
    monkeypatch.setenv("AGENTTAINT_API_AUTH", "off")
    monkeypatch.setenv("AGENTTAINT_DATABASE_URL", f"sqlite+pysqlite:///{tmp_path / 'l.db'}")
    client = TestClient(app)
    assert client.post("/api/v1/demo/seed").status_code == 409
    assert client.post("/api/v1/session/clear").status_code == 409


def test_required_auth_gates_api_but_not_static_ui(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agenttaint_api import app as appmod
    from agenttaint_api.app import enforce_api_auth  # noqa: F401  (middleware present)
    from fastapi import FastAPI
    from fastapi.staticfiles import StaticFiles

    (tmp_path / "index.html").write_text("<html>AgentTaint</html>")
    monkeypatch.setenv("AGENTTAINT_API_AUTH", "required")
    monkeypatch.setenv("AGENTTAINT_DASHBOARD_TOKEN", "t" * 40)
    monkeypatch.delenv("AGENTTAINT_DATABASE_URL", raising=False)
    test_app: FastAPI = appmod.app
    test_app.mount("/ui-test", StaticFiles(directory=tmp_path, html=True), name="ui-test")
    client = TestClient(test_app)
    assert client.get("/ui-test/").status_code == 200
    assert client.get("/api/v1/decisions").status_code == 401
    ok = client.get("/api/v1/decisions", headers={"X-AgentTaint-Token": "t" * 40})
    assert ok.status_code == 200
    assert client.get("/api/v1/health").status_code == 200
