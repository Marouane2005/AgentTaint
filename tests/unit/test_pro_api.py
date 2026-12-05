"""Pro routes: history, policies, reports. Gated by a license; read-only demo preview."""

from __future__ import annotations

import base64
import csv
import io
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from agenttaint_api import billing, site
from agenttaint_api import state as state_mod
from agenttaint_api.app import app
from agenttaint_core.schemas import (
    DecisionOutcome,
    DecisionReason,
    RiskTier,
    ToolCallDecision,
)
from agenttaint_pro import issue_key
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

GOOD_POLICY = "engine: cedar\nconfirm_untrusted_influence: true\ndenylist_tools: [shell.exec]\n"
APPROVER = "p" * 32
DASHBOARD = "d" * 32

_ENV = (
    "AGENTTAINT_LICENSE_KEY",
    "AGENTTAINT_DEMO_MODE",
    "AGENTTAINT_DASHBOARD_TOKEN",
    "AGENTTAINT_APPROVER_TOKEN",
    "AGENTTAINT_API_AUTH",
    "AGENTTAINT_DATABASE_URL",
)

# method, path, json body (None for GET), feature name in the 402 body
ROUTES: list[tuple[str, str, dict[str, Any] | None, str]] = [
    ("GET", "/api/v1/pro/history", None, "history"),
    ("GET", "/api/v1/pro/history/export?format=csv", None, "history"),
    ("GET", "/api/v1/pro/history/export?format=json", None, "history"),
    ("GET", "/api/v1/pro/policies", None, "policies"),
    ("POST", "/api/v1/pro/policies", {"name": "p", "content": GOOD_POLICY}, "policies"),
    ("GET", "/api/v1/pro/policies/p/versions", None, "policies"),
    ("POST", "/api/v1/pro/policies/p/activate/1", {}, "policies"),
    ("GET", "/api/v1/pro/reports", None, "reports"),
    ("GET", "/api/v1/pro/reports?format=md", None, "reports"),
    ("GET", "/api/v1/pro/reports?period=month&format=csv", None, "reports"),
]


def _public(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


@pytest.fixture
def pair() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def make_key(pair: Ed25519PrivateKey) -> Any:
    def make(**kw: Any) -> str:
        args: dict[str, Any] = {
            "sub": "ctm_test",
            "exp": int(time.time()) + 20 * 86400,
            "private_key": pair,
        }
        args.update(kw)
        return issue_key(**args)

    return make


@pytest.fixture(autouse=True)
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, pair: Ed25519PrivateKey) -> Iterator[None]:
    for name in _ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("AGENTTAINT_LICENSE_PUBLIC_KEY", _public(pair))
    monkeypatch.setenv("AGENTTAINT_SITE_DB_URL", f"sqlite+pysqlite:///{tmp_path / 'site.db'}")
    site.reset_engine_for_tests()
    billing.LICENSE_LIMITER.reset()
    state_mod.reset_state_for_tests()
    yield
    site.reset_engine_for_tests()
    state_mod.reset_state_for_tests()


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture
def licensed(make_key: Any, monkeypatch: pytest.MonkeyPatch, client: TestClient) -> TestClient:
    monkeypatch.setenv("AGENTTAINT_LICENSE_KEY", make_key())
    return client


def _decision(
    i: int,
    *,
    tool: str = "email.send",
    outcome: DecisionOutcome = DecisionOutcome.ALLOW,
    risk: RiskTier = RiskTier.LOW,
    when: datetime | None = None,
    untrusted: bool = False,
    **kw: Any,
) -> ToolCallDecision:
    reasons = [DecisionReason(argument="to", span_origin="UNTRUSTED_TOOL")] if untrusted else []
    return ToolCallDecision(
        call_id=f"call-{i:04d}",
        tool=tool,
        risk_tier=risk,
        arguments_hash="h",
        decision=outcome,
        created_at=when or datetime.now(UTC) - timedelta(minutes=i),
        reasons=reasons,
        **kw,
    )


@pytest.fixture
def seeded() -> None:
    audit = state_mod.get_state().audit
    now = datetime.now(UTC)
    rows = [
        _decision(
            1, tool="email.send", outcome=DecisionOutcome.BLOCK, risk=RiskTier.HIGH, untrusted=True
        ),
        _decision(
            2,
            tool="email.send",
            outcome=DecisionOutcome.CONFIRM,
            risk=RiskTier.HIGH,
            untrusted=True,
        ),
        _decision(3, tool="email.send", outcome=DecisionOutcome.ALLOW, risk=RiskTier.HIGH),
        _decision(4, tool="files.read", outcome=DecisionOutcome.ALLOW, risk=RiskTier.LOW),
        _decision(5, tool="files.read", outcome=DecisionOutcome.ALLOW, risk=RiskTier.LOW),
        _decision(
            6,
            tool="shell.exec",
            outcome=DecisionOutcome.BLOCK,
            risk=RiskTier.HIGH,
            agent_id="agent_x",
        ),
        _decision(
            7,
            tool="files.read",
            outcome=DecisionOutcome.ALLOW,
            risk=RiskTier.MEDIUM,
            when=now - timedelta(days=3),
        ),
        _decision(
            8,
            tool="old.tool",
            outcome=DecisionOutcome.BLOCK,
            risk=RiskTier.HIGH,
            when=now - timedelta(days=40),
        ),
    ]
    for row in rows:
        audit.record(row)


# --- license gate -------------------------------------------------------------


@pytest.mark.parametrize(("method", "path", "body", "feature"), ROUTES)
def test_every_pro_route_is_402_without_a_license(
    client: TestClient, method: str, path: str, body: dict[str, Any] | None, feature: str
) -> None:
    reply = client.request(method, path, json=body)
    assert reply.status_code == 402
    assert reply.json() == {"error": "pro_required", "feature": feature}


@pytest.mark.parametrize(("method", "path", "body", "feature"), ROUTES)
def test_expired_forged_or_featureless_license_is_402(
    client: TestClient,
    make_key: Any,
    monkeypatch: pytest.MonkeyPatch,
    method: str,
    path: str,
    body: dict[str, Any] | None,
    feature: str,
) -> None:
    other = Ed25519PrivateKey.generate()
    bad_keys = [
        make_key(exp=int(time.time()) - 5, iat=int(time.time()) - 99),
        make_key(private_key=other),
        make_key(features=["support"]),
    ]
    for key in bad_keys:
        monkeypatch.setenv("AGENTTAINT_LICENSE_KEY", key)
        assert client.request(method, path, json=body).status_code == 402


def test_single_feature_license_unlocks_only_that_feature(
    client: TestClient, make_key: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTTAINT_LICENSE_KEY", make_key(features=["reports"]))
    assert client.get("/api/v1/pro/reports").status_code == 200
    assert client.get("/api/v1/pro/history").status_code == 402
    assert client.get("/api/v1/pro/policies").status_code == 402


def test_demo_mode_does_not_unlock_a_non_demo_server(client: TestClient) -> None:
    # No AGENTTAINT_DEMO_MODE here: the preview path exists only on a demo server.
    assert client.get("/api/v1/pro/history").status_code == 402
    assert client.get("/api/v1/pro/policies/default/versions").status_code == 402


# --- history ------------------------------------------------------------------


def _ids(reply: Any) -> list[str]:
    assert reply.status_code == 200, reply.text
    return [d["call_id"] for d in reply.json()["items"]]


def test_history_filters(licensed: TestClient, seeded: None) -> None:
    get = licensed.get
    assert len(_ids(get("/api/v1/pro/history?limit=500"))) == 8
    assert _ids(get("/api/v1/pro/history?tool=shell.exec")) == ["call-0006"]
    assert sorted(_ids(get("/api/v1/pro/history?verdict=block"))) == [
        "call-0001",
        "call-0006",
        "call-0008",
    ]
    assert _ids(get("/api/v1/pro/history?verdict=CONFIRM")) == ["call-0002"]
    assert sorted(_ids(get("/api/v1/pro/history?risk=medium"))) == ["call-0007"]
    assert _ids(get("/api/v1/pro/history?q=agent_x")) == ["call-0006"]
    since = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    assert len(_ids(get("/api/v1/pro/history", params={"since": since, "limit": 500}))) == 6
    until = (datetime.now(UTC) - timedelta(days=30)).isoformat()
    assert _ids(get("/api/v1/pro/history", params={"until": until})) == ["call-0008"]
    combined = get("/api/v1/pro/history?tool=email.send&verdict=BLOCK&risk=HIGH")
    assert _ids(combined) == ["call-0001"]


def test_history_naive_timestamps_are_read_as_utc(licensed: TestClient, seeded: None) -> None:
    naive = (datetime.now(UTC) - timedelta(days=30)).replace(tzinfo=None).isoformat()
    assert _ids(licensed.get("/api/v1/pro/history", params={"until": naive})) == ["call-0008"]


def test_history_rejects_bad_filters(licensed: TestClient) -> None:
    for query in (
        "verdict=maybe",
        "risk=extreme",
        "since=yesterday",
        "limit=0",
        "limit=501",
        "cursor=!!",
    ):
        assert licensed.get(f"/api/v1/pro/history?{query}").status_code == 422, query


def test_history_cursor_pages_through_every_row_once(licensed: TestClient, seeded: None) -> None:
    seen: list[str] = []
    cursor: str | None = None
    pages = 0
    while True:
        params: dict[str, Any] = {"limit": 3}
        if cursor:
            params["cursor"] = cursor
        body = licensed.get("/api/v1/pro/history", params=params).json()
        seen += [d["call_id"] for d in body["items"]]
        assert body["total"] == 8
        pages += 1
        cursor = body["next_cursor"]
        if cursor is None:
            break
    assert pages == 3
    assert len(seen) == len(set(seen)) == 8
    assert seen == sorted(seen)  # newest first == lowest minute offsets first


def test_history_export_csv_and_json_use_the_same_filters(
    licensed: TestClient, seeded: None
) -> None:
    reply = licensed.get("/api/v1/pro/history/export?format=csv&verdict=BLOCK&tool=email.send")
    assert reply.status_code == 200
    assert reply.headers["content-type"].startswith("text/csv")
    assert "attachment" in reply.headers["content-disposition"]
    rows = list(csv.DictReader(io.StringIO(reply.text)))
    assert [r["call_id"] for r in rows] == ["call-0001"]
    assert rows[0]["decision"] == "BLOCK" and rows[0]["tool"] == "email.send"
    body = licensed.get("/api/v1/pro/history/export?format=json&verdict=BLOCK").json()
    assert body["count"] == 3 and body["truncated"] is False
    assert {i["call_id"] for i in body["items"]} == {"call-0001", "call-0006", "call-0008"}
    assert licensed.get("/api/v1/pro/history/export?format=xml").status_code == 422


def test_csv_export_neutralises_spreadsheet_formulas(licensed: TestClient) -> None:
    state_mod.get_state().audit.record(
        _decision(1, tool='=HYPERLINK("http://evil")', explanation="@SUM(A1)")
    )
    text = licensed.get("/api/v1/pro/history/export?format=csv").text
    rows = list(csv.DictReader(io.StringIO(text)))
    assert rows[0]["tool"].startswith("'=")
    assert rows[0]["explanation"] == "'@SUM(A1)"


def test_history_export_marks_truncation(
    licensed: TestClient, seeded: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agenttaint_api import pro_api

    monkeypatch.setattr(pro_api, "EXPORT_MAX_ROWS", 3)
    body = licensed.get("/api/v1/pro/history/export?format=json").json()
    assert (body["count"], body["total"], body["truncated"]) == (3, 8, True)


# --- policies -----------------------------------------------------------------


def _create(
    client: TestClient, name: str = "default", content: str = GOOD_POLICY, **kw: Any
) -> Any:
    return client.post("/api/v1/pro/policies", json={"name": name, "content": content, **kw})


def test_policy_versioning_activation_and_rollback(licensed: TestClient) -> None:
    first = _create(licensed, note="baseline", author="ana")
    assert first.status_code == 201
    assert first.json()["version"] == 1 and first.json()["active"] is False
    second = _create(
        licensed, content=GOOD_POLICY + "fail_closed_unknown_high: true\n", note="tighten"
    )
    assert second.json()["version"] == 2

    listing = licensed.get("/api/v1/pro/policies").json()
    assert "restart" in listing["note"]
    [policy] = listing["policies"]
    assert (policy["name"], policy["active_version"], policy["latest_version"]) == (
        "default",
        None,
        2,
    )

    assert (
        licensed.post("/api/v1/pro/policies/default/activate/2", json={"note": "go"}).status_code
        == 200
    )
    versions = licensed.get("/api/v1/pro/policies/default/versions").json()
    assert versions["active_version"] == 2
    assert [v["version"] for v in versions["versions"]] == [2, 1]
    assert [v["active"] for v in versions["versions"]] == [True, False]
    assert "+fail_closed_unknown_high: true" in versions["versions"][0]["diff"]
    assert versions["versions"][1]["note"] == "baseline"
    assert versions["versions"][1]["content"] == GOOD_POLICY

    rollback = licensed.post("/api/v1/pro/policies/default/activate/1")
    assert rollback.json()["active_version"] == 1
    assert licensed.get("/api/v1/pro/policies").json()["policies"][0]["active_version"] == 1


@pytest.mark.parametrize(
    "content",
    [
        "engine: nonsense\n",
        "allow_trusted_authority: 'false'\n",  # quoted bool: the loader rejects it
        "risk_overrides: {email.send: EXTREME}\n",
        "- just\n- a list\n",
        "key: [unclosed\n",
        "a: &x [1, 2]\nb: *x\n",  # aliases are refused
        "denylist_tools: " + "x" * (70 * 1024) + "\n",
    ],
)
def test_invalid_policies_are_rejected_and_not_stored(licensed: TestClient, content: str) -> None:
    reply = _create(licensed, content=content)
    assert reply.status_code == 422, reply.text
    assert "/tmp" not in reply.text
    assert licensed.get("/api/v1/pro/policies").json()["policies"] == []


def test_invalid_policy_names_are_rejected(licensed: TestClient) -> None:
    for name in ("Upper", "has space", "../etc", "-lead", "x" * 65):
        assert _create(licensed, name=name).status_code == 422, name
    assert licensed.get("/api/v1/pro/policies/Bad Name/versions").status_code in {404, 422}


def test_activating_unknown_policy_or_version_is_404(licensed: TestClient) -> None:
    assert licensed.post("/api/v1/pro/policies/nope/activate/1").status_code == 404
    _create(licensed)
    assert licensed.post("/api/v1/pro/policies/default/activate/9").status_code == 404
    assert licensed.get("/api/v1/pro/policies/nope/versions").status_code == 404


def test_policy_writes_require_the_approver_token_when_auth_is_on(
    licensed: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTTAINT_API_AUTH", "required")
    monkeypatch.setenv("AGENTTAINT_DASHBOARD_TOKEN", DASHBOARD)
    monkeypatch.setenv("AGENTTAINT_APPROVER_TOKEN", APPROVER)
    dash = {"X-AgentTaint-Token": DASHBOARD}
    body = {"name": "default", "content": GOOD_POLICY}
    assert licensed.post("/api/v1/pro/policies", json=body).status_code == 401  # no tokens
    assert licensed.post("/api/v1/pro/policies", json=body, headers=dash).status_code == 401
    wrong = {**dash, "X-AgentTaint-Approver": "x" * 32}
    assert licensed.post("/api/v1/pro/policies", json=body, headers=wrong).status_code == 401
    ok = {**dash, "X-AgentTaint-Approver": APPROVER}
    assert licensed.post("/api/v1/pro/policies", json=body, headers=ok).status_code == 201
    assert licensed.post("/api/v1/pro/policies/default/activate/1", headers=dash).status_code == 401
    assert licensed.post("/api/v1/pro/policies/default/activate/1", headers=ok).status_code == 200
    # Reads need only the dashboard token.
    assert licensed.get("/api/v1/pro/policies").status_code == 401
    assert licensed.get("/api/v1/pro/policies", headers=dash).status_code == 200


def test_policy_auth_failure_comes_before_the_license_check(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTTAINT_API_AUTH", "mutations")
    monkeypatch.setenv("AGENTTAINT_DASHBOARD_TOKEN", DASHBOARD)
    monkeypatch.setenv("AGENTTAINT_APPROVER_TOKEN", APPROVER)
    reply = _create(client, headers={})
    assert reply.status_code == 401  # not 402: unauthenticated callers learn nothing


# --- reports ------------------------------------------------------------------


def test_weekly_report_counts(licensed: TestClient, seeded: None) -> None:
    body = licensed.get("/api/v1/pro/reports?period=week").json()
    assert body["period"] == "week"
    assert body["totals"] == {"decisions": 7, "allowed": 4, "confirmed": 1, "blocked": 2}
    assert body["truncated"] is False
    tools = body["top_risky_tools"]
    assert [t["tool"] for t in tools] == ["email.send", "shell.exec"]
    assert tools[0] == {
        "tool": "email.send",
        "calls": 3,
        "blocked": 1,
        "confirmed": 1,
        "high_risk_calls": 3,
    }
    trend = body["untrusted_trend"]
    assert len(trend) == 7 and trend[-1]["date"] == datetime.now(UTC).date().isoformat()
    assert trend[-1]["untrusted"] == 2 and trend[-1]["decisions"] >= 5
    assert sum(d["decisions"] for d in trend) == 7
    assert body["policy_changes"] == []


def test_monthly_report_window_and_end_date(licensed: TestClient, seeded: None) -> None:
    month = licensed.get("/api/v1/pro/reports?period=month").json()
    assert len(month["untrusted_trend"]) == 30
    assert month["totals"]["decisions"] == 7  # the 40-day-old row is outside the window
    end = (datetime.now(UTC) - timedelta(days=40)).date().isoformat()
    old = licensed.get(f"/api/v1/pro/reports?period=week&end={end}").json()
    assert old["end"] == end
    assert old["totals"]["blocked"] == 1 and old["totals"]["decisions"] == 1
    assert old["top_risky_tools"][0]["tool"] == "old.tool"


def test_report_lists_policy_changes_in_the_period(licensed: TestClient) -> None:
    _create(licensed, note="first cut", author="ana")
    licensed.post("/api/v1/pro/policies/default/activate/1", json={"note": "ship it"})
    changes = licensed.get("/api/v1/pro/reports").json()["policy_changes"]
    assert [(c["action"], c["version"]) for c in changes] == [("created", 1), ("activated", 1)]
    assert changes[0]["author"] == "ana" and changes[1]["note"] == "ship it"
    past = (datetime.now(UTC) - timedelta(days=60)).date().isoformat()
    assert licensed.get(f"/api/v1/pro/reports?end={past}").json()["policy_changes"] == []


def test_report_downloads(licensed: TestClient, seeded: None) -> None:
    _create(licensed, note="a | b\nnew line")
    md = licensed.get("/api/v1/pro/reports?format=md")
    assert md.status_code == 200
    assert md.headers["content-type"].startswith("text/markdown")
    assert "attachment" in md.headers["content-disposition"]
    assert "# AgentTaint week report" in md.text
    assert "| email.send | 3 | 1 | 1 | 3 |" in md.text
    assert "a b new line" in md.text  # no table/line breakout from a note
    csv_reply = licensed.get("/api/v1/pro/reports?format=csv&period=month")
    rows = list(csv.DictReader(io.StringIO(csv_reply.text)))
    sections = {r["section"] for r in rows}
    assert sections == {"totals", "top_risky_tools", "untrusted_trend", "policy_changes"}
    assert {"key": "blocked", "value": "2"}.items() <= next(
        r for r in rows if r["key"] == "blocked"
    ).items()


def test_report_rejects_bad_parameters(licensed: TestClient) -> None:
    for query in ("period=year", "format=pdf", "end=not-a-date"):
        assert licensed.get(f"/api/v1/pro/reports?{query}").status_code == 422, query


def test_report_flags_truncation(
    licensed: TestClient, seeded: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agenttaint_api import pro_api

    monkeypatch.setattr(pro_api, "REPORT_MAX_ROWS", 2)
    monkeypatch.setattr(pro_api, "PAGE_SIZE", 2)
    body = licensed.get("/api/v1/pro/reports").json()
    assert body["truncated"] is True and body["totals"]["decisions"] == 2


# --- public demo: read-only preview --------------------------------------------


@pytest.fixture
def demo(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    monkeypatch.setenv("AGENTTAINT_DEMO_MODE", "1")
    monkeypatch.setenv("AGENTTAINT_API_AUTH", "off")
    monkeypatch.setenv("AGENTTAINT_SEED_SCENARIOS", "2")
    with TestClient(app) as client:  # runs the lifespan that seeds the demo session
        yield client


def test_demo_serves_read_only_previews_without_a_license(demo: TestClient) -> None:
    history = demo.get("/api/v1/pro/history?limit=5")
    assert history.status_code == 200
    assert history.json()["demo"] is True and history.json()["total"] > 0
    assert demo.get("/api/v1/pro/history/export?format=json").status_code == 200

    policies = demo.get("/api/v1/pro/policies").json()
    assert policies["demo"] is True and policies["policies"][0]["name"] == "default"
    versions = demo.get("/api/v1/pro/policies/default/versions").json()["versions"]
    assert [v["version"] for v in versions] == [2, 1] and versions[0]["active"] is True
    assert demo.get("/api/v1/pro/policies/other/versions").status_code == 404

    report = demo.get("/api/v1/pro/reports?period=week")
    assert report.status_code == 200 and report.json()["demo"] is True
    assert report.json()["totals"]["decisions"] > 0
    assert demo.get("/api/v1/pro/reports?format=md").status_code == 200


def test_demo_policies_are_valid_policies() -> None:
    from agenttaint_api import pro_api

    for version in (1, 2):
        pro_api.validate_policy_text(pro_api._demo_policy(version))


def test_demo_writes_are_403_even_with_a_valid_license(
    demo: TestClient, make_key: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    for _ in range(2):
        assert _create(demo).status_code == 403
        assert demo.post("/api/v1/pro/policies/default/activate/1").status_code == 403
        monkeypatch.setenv("AGENTTAINT_LICENSE_KEY", make_key())  # a license changes nothing
    with site.engine().connect() as conn:
        from sqlalchemy import text

        assert conn.execute(text("select count(*) from agenttaint_policy_versions")).scalar() == 0


def test_demo_license_status_never_reads_a_key(
    demo: TestClient, make_key: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTTAINT_LICENSE_KEY", make_key())
    assert demo.get("/api/v1/license").json() == {"active": False, "demo_preview": True}
