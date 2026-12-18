"""The free edition stands alone: the 1.0.0 surface, no Pro code, no Pro switches.

These tests pin what PyPI 1.0.0 users rely on and the separation rules in
docs/editions.md: nothing public depends on or imports AgentTaint Pro, environment
variables cannot turn Pro features on, and enforcement code never reaches the plugin
loader.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]

# The HTTP API of the 1.0.0 release (tag v1.0.0), plus the read-only edition routes.
API_1_0_0 = {
    ("GET", "/api/v1/benchmarks"),
    ("GET", "/api/v1/confirmations"),
    ("POST", "/api/v1/confirmations/{confirmation_id}/approve"),
    ("POST", "/api/v1/confirmations/{confirmation_id}/deny"),
    ("GET", "/api/v1/decisions"),
    ("GET", "/api/v1/decisions/{call_id}"),
    ("POST", "/api/v1/demo/custom"),
    ("POST", "/api/v1/demo/run"),
    ("GET", "/api/v1/demo/scenarios"),
    ("POST", "/api/v1/demo/seed"),
    ("GET", "/api/v1/graph/export"),
    ("GET", "/api/v1/health"),
    ("GET", "/api/v1/metrics/overview"),
    ("GET", "/api/v1/reconstruction"),
    ("POST", "/api/v1/session/clear"),
    ("GET", "/api/v1/spans/{span_id}"),
    ("GET", "/api/v1/spans/{span_id}/ancestors"),
    ("GET", "/api/v1/traces"),
    ("POST", "/api/v1/waitlist"),
    ("GET", "/api/v1/admin/waitlist"),
    ("DELETE", "/api/v1/admin/waitlist/{email}"),
}
EDITION_ROUTES = {("GET", "/api/v1/capabilities"), ("GET", "/api/v1/license")}

ENFORCEMENT_PACKAGES = [
    "packages/core/src",
    "packages/provenance/src",
    "packages/risk/src",
    "packages/policy/src",
    "packages/audit/src",
    "packages/reconstruction/src",
    "packages/agent_sdk/src",
    "packages/mcp_proxy/src",
]

PRO_IMPORT = re.compile(r"^\s*(from|import)\s+agenttaint_pro\b", re.MULTILINE)


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[TestClient]:
    from agenttaint_api import app as appmod
    from agenttaint_api import state

    for key in (
        "AGENTTAINT_DATABASE_URL",
        "AGENTTAINT_SECURITY_DB_URL",
        "AGENTTAINT_SITE_DB_URL",
        "AGENTTAINT_DEMO_MODE",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("AGENTTAINT_API_AUTH", "off")
    appmod.LIMITER.reset()
    state.reset_state_for_tests()
    with TestClient(appmod.app) as c:
        yield c
    appmod.LIMITER.reset()
    state.reset_state_for_tests()


def _routes(client: TestClient) -> set[tuple[str, str]]:
    spec = client.get("/openapi.json").json()
    return {(method.upper(), path) for path, ops in spec["paths"].items() for method in ops}


def test_api_surface_is_1_0_0_plus_edition_routes(client: TestClient) -> None:
    # /healthz is the liveness check added for the public demo. It is outside /api.
    assert _routes(client) == API_1_0_0 | EDITION_ROUTES | {("GET", "/healthz")}


def test_capabilities_report_free(client: TestClient) -> None:
    assert client.get("/api/v1/capabilities").json() == {
        "edition": "free",
        "plugin_api_version": 1,
        "plugins": [],
        "features": [],
        "ui": None,
        "plugin_errors": 0,
    }


def test_license_route_reports_free(client: TestClient) -> None:
    body = client.get("/api/v1/license").json()
    assert body["active"] is False and body["edition"] == "free" and body["features"] == []


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/billing/licenses",
        "/api/v1/billing/paddle/webhook",
        "/api/v1/billing/license/claim?transaction_id=txn_0123456789",
    ],
)
def test_billing_routes_do_not_exist(client: TestClient, path: str) -> None:
    assert client.get(path).status_code == 404
    assert client.post(path).status_code in {404, 405}


@pytest.mark.parametrize(
    "path", ["/api/v1/pro/history", "/api/v1/pro/reports", "/api/v1/pro/policies", "/pro/"]
)
def test_pro_routes_require_a_license(client: TestClient, path: str) -> None:
    for response in (client.get(path), client.post(path)):
        assert response.status_code == 403
        assert response.json()["detail"] == "AgentTaint Pro license required"


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("AGENTTAINT_DEMO_MODE", "1"),
        ("AGENTTAINT_LICENSE_KEY", "ATP1.eyJwbGFuIjoicHJvIn0.c2ln"),
        ("AGENTTAINT_LICENSE_PUBLIC_KEY", "A" * 43 + "="),
        ("AGENTTAINT_PRO", "1"),
        ("AGENTTAINT_EDITION", "pro"),
    ],
)
def test_environment_cannot_enable_pro(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str, value: str
) -> None:
    from agenttaint_api import app as appmod
    from agenttaint_api import plugins, site, state

    monkeypatch.setenv(name, value)
    monkeypatch.setenv("AGENTTAINT_API_AUTH", "off")
    monkeypatch.setenv("AGENTTAINT_SITE_DB_URL", f"sqlite+pysqlite:///{tmp_path / 'site.db'}")
    site.reset_engine_for_tests()
    appmod.LIMITER.reset()
    state.reset_state_for_tests()
    try:
        # What a fresh server process would compute from this environment:
        fresh = plugins.capabilities(plugins.load_plugins())
        assert fresh["edition"] == "free" and fresh["features"] == []
        with TestClient(appmod.app) as c:
            assert c.get("/api/v1/capabilities").json()["edition"] == "free"
            assert c.get("/api/v1/license").json()["active"] is False
            assert c.get("/api/v1/pro/reports").status_code == 403
    finally:
        site.reset_engine_for_tests()
        appmod.LIMITER.reset()
        state.reset_state_for_tests()


def _public_pyprojects() -> list[Path]:
    found = []
    for path in ROOT.rglob("pyproject.toml"):
        rel = path.relative_to(ROOT).parts
        if rel[0] in {"packaging", "node_modules", ".venv", "venv"} or "node_modules" in rel:
            continue
        found.append(path)
    return found


def test_no_public_package_depends_on_pro() -> None:
    pyprojects = _public_pyprojects()
    assert len(pyprojects) >= 15
    for path in pyprojects:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        project = data.get("project", {})
        deps = list(project.get("dependencies", []))
        for extra in project.get("optional-dependencies", {}).values():
            deps += extra
        offenders = [d for d in deps if re.match(r"^agenttaint[-_]pro\b", d.strip(), re.I)]
        assert not offenders, f"{path.relative_to(ROOT)} depends on {offenders}"


def test_pro_package_is_not_in_the_repository() -> None:
    assert not (ROOT / "packages" / "pro").exists()
    assert not list(ROOT.glob("packages/*/src/agenttaint_pro"))


def _python_sources() -> list[Path]:
    return [
        p
        for top in ("packages", "integrations", "scripts", "apps")
        for p in (ROOT / top).rglob("*.py")
        if "node_modules" not in p.parts
    ]


def test_no_public_source_imports_pro() -> None:
    offenders = [
        str(p.relative_to(ROOT))
        for p in _python_sources()
        if PRO_IMPORT.search(p.read_text(encoding="utf-8", errors="replace"))
    ]
    assert offenders == []


def test_enforcement_packages_never_reach_the_plugin_loader() -> None:
    offenders = []
    for pkg in ENFORCEMENT_PACKAGES:
        for path in (ROOT / pkg).rglob("*.py"):
            text = path.read_text(encoding="utf-8", errors="replace")
            if (
                "agenttaint_api.plugins" in text
                or "agenttaint_api.entitlement" in text
                or "AGENTTAINT_PLUGINS" in text
            ):
                offenders.append(str(path.relative_to(ROOT)))
            if re.search(r"^\s*(from|import)\s+agenttaint_api\b", text, re.MULTILINE):
                offenders.append(str(path.relative_to(ROOT)))
    assert offenders == []


def test_no_signing_material_or_billing_secrets_in_deploy_config() -> None:
    render = (ROOT / "render.yaml").read_text(encoding="utf-8")
    for secret in (
        "PADDLE_WEBHOOK_SECRET",
        "AGENTTAINT_LICENSE_SIGNING_KEY",
        "PADDLE_API_KEY",
    ):
        assert f"key: {secret}" not in render
    assert not (ROOT / "scripts" / "license_keygen.py").exists()
