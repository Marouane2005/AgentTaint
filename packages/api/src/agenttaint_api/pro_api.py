"""AgentTaint Pro routes: decision history, policy versions and team reports.

Every route sits behind ``require_pro(feature)``. In the public demo
(``AGENTTAINT_DEMO_MODE=1``) the GET routes are open as a read-only preview over
the seeded demo data, and every write answers 403. Nothing here touches the
enforcement path: activating a policy version only *records* it (see
docs/pro.md); the proxy reads its policy file when it starts.
"""

from __future__ import annotations

import base64
import binascii
import csv
import difflib
import io
import json
import re
import tempfile
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

import yaml
from agenttaint_audit.store import AuditStore
from agenttaint_core.schemas import ToolCallDecision
from agenttaint_policy.loader import load_gateway_options, load_policy
from agenttaint_pro import HISTORY, POLICIES, REPORTS
from fastapi import APIRouter, Depends, Header, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import DateTime, Integer, String, Text, UniqueConstraint, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Mapped, Session, mapped_column

from agenttaint_api import demo as demo_mod
from agenttaint_api.license import require_pro
from agenttaint_api.site import Base, engine
from agenttaint_api.state import get_state

router = APIRouter(prefix="/api/v1/pro")

_VERDICTS = {"ALLOW", "CONFIRM", "BLOCK"}
_RISKS = {"LOW", "MEDIUM", "HIGH"}
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
MAX_POLICY_BYTES = 64 * 1024
PAGE_SIZE = 500
EXPORT_MAX_ROWS = 10_000
REPORT_MAX_ROWS = 50_000
ACTIVATION_NOTE = (
    "Activation is recorded here. The proxy reads its policy file at startup, so a "
    "recorded version takes effect after you export it and restart the proxy."
)


# --- tables ---------------------------------------------------------------------


class PolicyRow(Base):
    __tablename__ = "agenttaint_policies"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    active_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class PolicyVersionRow(Base):
    __tablename__ = "agenttaint_policy_versions"
    __table_args__ = (UniqueConstraint("name", "version", name="uq_policy_name_version"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    note: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    author: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class PolicyEventRow(Base):
    __tablename__ = "agenttaint_policy_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    action: Mapped[str] = mapped_column(String(16), nullable=False)  # created | activated
    author: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    note: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)


# --- guards ---------------------------------------------------------------------


def _write_guard(feature: str) -> Callable[..., None]:
    """Demo: 403. Auth on: the approver/dashboard token. Then the license (402)."""

    def dependency(
        x_agenttaint_token: str | None = Header(default=None, alias="X-AgentTaint-Token"),
        x_agenttaint_approver: str | None = Header(default=None, alias="X-AgentTaint-Approver"),
    ) -> None:
        if demo_mod.demo_mode():
            raise HTTPException(status_code=403, detail="read-only in the public demo")
        from agenttaint_api import app as app_mod  # late: app.py imports this module

        if app_mod._auth_mode() != "off":
            app_mod._require_approval_token(x_agenttaint_token, x_agenttaint_approver)
        require_pro(feature)()

    return dependency


def _read_guard(feature: str) -> Callable[[], None]:
    return require_pro(feature, demo_preview=True)


# --- history --------------------------------------------------------------------


@dataclass(frozen=True)
class HistoryFilters:
    tool: str | None
    verdict: str | None
    risk: str | None
    since: datetime | None
    until: datetime | None
    q: str | None

    def as_kwargs(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "decision": self.verdict,
            "risk_tier": self.risk,
            "since": self.since,
            "until": self.until,
            "q": self.q,
        }


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def history_filters(
    tool: str | None = Query(default=None, max_length=128),
    verdict: str | None = Query(default=None, max_length=16),
    risk: str | None = Query(default=None, max_length=16),
    since: Annotated[datetime | None, Query()] = None,
    until: Annotated[datetime | None, Query()] = None,
    q: str | None = Query(default=None, max_length=200),
) -> HistoryFilters:
    verdict_value = verdict.upper() if verdict else None
    risk_value = risk.upper() if risk else None
    if verdict_value is not None and verdict_value not in _VERDICTS:
        raise HTTPException(status_code=422, detail="verdict must be ALLOW, CONFIRM or BLOCK")
    if risk_value is not None and risk_value not in _RISKS:
        raise HTTPException(status_code=422, detail="risk must be LOW, MEDIUM or HIGH")
    return HistoryFilters(
        tool or None, verdict_value, risk_value, _utc(since), _utc(until), q or None
    )


def _encode_cursor(decision: ToolCallDecision) -> str:
    raw = json.dumps({"t": decision.created_at.isoformat(), "c": decision.call_id})
    return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def _decode_cursor(cursor: str) -> tuple[datetime, str]:
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        parsed = json.loads(raw)
        moment = _utc(datetime.fromisoformat(parsed["t"]))
        call_id = parsed["c"]
        if moment is None or not isinstance(call_id, str):
            raise ValueError("bad cursor")
    except (binascii.Error, ValueError, KeyError, TypeError) as exc:
        raise HTTPException(status_code=422, detail="invalid cursor") from exc
    return moment, call_id


def _page(
    audit: AuditStore, filters: HistoryFilters, limit: int, after: tuple[datetime, str] | None
) -> tuple[list[ToolCallDecision], int, str | None]:
    """One keyset page (newest first) plus the total match count and next cursor."""
    rows, total = audit.query_decisions(limit=limit + 1, after=after, **filters.as_kwargs())
    more = len(rows) > limit
    rows = rows[:limit]
    return rows, total, (_encode_cursor(rows[-1]) if more and rows else None)


@router.get("/history", dependencies=[Depends(_read_guard(HISTORY))])
def pro_history(
    filters: Annotated[HistoryFilters, Depends(history_filters)],
    limit: int = Query(default=50, ge=1, le=PAGE_SIZE),
    cursor: str | None = Query(default=None, max_length=512),
) -> dict[str, Any]:
    after = _decode_cursor(cursor) if cursor else None
    rows, total, next_cursor = _page(get_state().audit, filters, limit, after)
    return {
        "demo": demo_mod.demo_mode(),
        "items": [d.model_dump(mode="json") for d in rows],
        "total": total,
        "limit": limit,
        "next_cursor": next_cursor,
    }


_CSV_COLUMNS = [
    "created_at",
    "call_id",
    "session_id",
    "agent_id",
    "tool",
    "risk_tier",
    "decision",
    "provenance_status",
    "policy_id",
    "reason",
    "explanation",
]


def _csv_cell(value: Any) -> str:
    """Neutralise spreadsheet formulas: tool names and reasons can come from untrusted text."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in {"=", "+", "-", "@", "\t", "\r"} else text


def _decision_row(d: ToolCallDecision) -> dict[str, str]:
    values = {
        "created_at": d.created_at.isoformat(),
        "call_id": d.call_id,
        "session_id": d.session_id,
        "agent_id": d.agent_id,
        "tool": d.tool,
        "risk_tier": d.risk_tier.value,
        "decision": d.decision.value,
        "provenance_status": d.provenance_status.value,
        "policy_id": d.policy_id,
        "reason": d.reason,
        "explanation": d.explanation,
    }
    return {k: _csv_cell(v) for k, v in values.items()}


def _csv_text(columns: list[str], rows: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=columns)
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()


@router.get("/history/export", response_model=None, dependencies=[Depends(_read_guard(HISTORY))])
def pro_history_export(
    filters: Annotated[HistoryFilters, Depends(history_filters)],
    format: str = Query(default="csv", pattern="^(csv|json)$"),
) -> dict[str, Any] | PlainTextResponse:
    audit = get_state().audit
    items: list[ToolCallDecision] = []
    after: tuple[datetime, str] | None = None
    total = 0
    while len(items) < EXPORT_MAX_ROWS:
        rows, total, nxt = _page(
            audit, filters, min(PAGE_SIZE, EXPORT_MAX_ROWS - len(items)), after
        )
        items.extend(rows)
        if nxt is None:
            break
        after = _decode_cursor(nxt)
    truncated = total > len(items)
    if format == "json":
        return {
            "demo": demo_mod.demo_mode(),
            "count": len(items),
            "total": total,
            "truncated": truncated,
            "items": [d.model_dump(mode="json") for d in items],
        }
    return PlainTextResponse(
        _csv_text(_CSV_COLUMNS, [_decision_row(d) for d in items]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=agenttaint-history.csv"},
    )


# --- policies -------------------------------------------------------------------


class PolicyUpload(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    content: str = Field(min_length=1)
    note: str = Field(default="", max_length=500)
    author: str = Field(default="", max_length=80)


def _check_name(name: str) -> str:
    if not _NAME_RE.match(name):
        raise HTTPException(
            status_code=422,
            detail="policy name must be 1-64 chars of a-z, 0-9, '.', '_' or '-'",
        )
    return name


def validate_policy_text(content: str) -> None:
    """Run the text through the same loaders the proxy uses; 422 on any rejection."""
    if len(content.encode("utf-8")) > MAX_POLICY_BYTES:
        raise HTTPException(status_code=422, detail=f"policy exceeds {MAX_POLICY_BYTES} bytes")
    try:
        # Anchors/aliases let a small file expand into a huge structure; policies never need them.
        if any(isinstance(e, yaml.AliasEvent) for e in yaml.parse(content)):
            raise HTTPException(status_code=422, detail="YAML aliases are not allowed in policies")
    except yaml.YAMLError as exc:
        raise HTTPException(status_code=422, detail=f"invalid YAML: {exc}") from exc
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "policy.yaml"
        path.write_text(content, encoding="utf-8")
        try:
            load_policy(path)  # decision flags, engine selection and the Cedar policy set
            load_gateway_options(path)  # trusted_values and risk_overrides
        except Exception as exc:  # loaders raise ValueError/Configuration errors; all mean "reject"
            message = str(exc).replace(str(path), "policy")
            raise HTTPException(status_code=422, detail=f"invalid policy: {message}") from exc


def _iso(value: datetime | None) -> str | None:
    moment = _utc(value)
    return moment.isoformat() if moment else None


def _version_view(row: PolicyVersionRow, active: int | None) -> dict[str, Any]:
    return {
        "name": row.name,
        "version": row.version,
        "note": row.note,
        "author": row.author,
        "created_at": _iso(row.created_at),
        "active": row.version == active,
    }


def _summary(session: Session, policy: PolicyRow) -> dict[str, Any]:
    latest, count, updated = session.execute(
        select(
            func.max(PolicyVersionRow.version),
            func.count(PolicyVersionRow.id),
            func.max(PolicyVersionRow.created_at),
        ).where(PolicyVersionRow.name == policy.name)
    ).one()
    return {
        "name": policy.name,
        "active_version": policy.active_version,
        "latest_version": latest,
        "versions": count,
        "updated_at": _iso(updated),
    }


def _demo_policy(version: int) -> str:
    flags = "confirm_untrusted_influence: true\n" if version > 1 else ""
    return f"engine: cedar\ndenylist_tools: []\n{flags}confirm_medium_untrusted: true\n"


def _demo_versions(now: datetime) -> list[dict[str, Any]]:
    notes = ["Baseline from the shipped policy", "Confirm calls influenced by untrusted content"]
    out = []
    for version, note in enumerate(notes, start=1):
        content = _demo_policy(version)
        out.append(
            {
                "name": "default",
                "version": version,
                "note": note,
                "author": "demo",
                "created_at": (now - timedelta(days=9 - 3 * version)).isoformat(),
                "active": version == 2,
                "content": content,
            }
        )
    return out


def _with_diffs(versions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Add a unified diff from the previous version (oldest first in ``versions``)."""
    previous = ""
    for item in versions:
        item["diff"] = "".join(
            difflib.unified_diff(
                previous.splitlines(keepends=True),
                item["content"].splitlines(keepends=True),
                fromfile=f"v{item['version'] - 1}" if previous else "/dev/null",
                tofile=f"v{item['version']}",
            )
        )
        previous = item["content"]
    return versions


@router.get("/policies", dependencies=[Depends(_read_guard(POLICIES))])
def pro_policies() -> dict[str, Any]:
    if demo_mod.demo_mode():
        return {
            "demo": True,
            "note": ACTIVATION_NOTE,
            "policies": [
                {
                    "name": "default",
                    "active_version": 2,
                    "latest_version": 2,
                    "versions": 2,
                    "updated_at": _demo_versions(datetime.now(UTC))[-1]["created_at"],
                }
            ],
        }
    with Session(engine()) as session:
        rows = session.scalars(select(PolicyRow).order_by(PolicyRow.name)).all()
        return {
            "demo": False,
            "note": ACTIVATION_NOTE,
            "policies": [_summary(session, p) for p in rows],
        }


@router.post("/policies", status_code=201, dependencies=[Depends(_write_guard(POLICIES))])
def pro_policy_create(body: PolicyUpload) -> dict[str, Any]:
    name = _check_name(body.name)
    validate_policy_text(body.content)
    now = datetime.now(UTC)
    for _attempt in range(3):  # a concurrent upload may take the next number first
        with Session(engine()) as session:
            if session.get(PolicyRow, name) is None:
                session.add(PolicyRow(name=name, created_at=now))
            latest = session.scalar(
                select(func.max(PolicyVersionRow.version)).where(PolicyVersionRow.name == name)
            )
            row = PolicyVersionRow(
                name=name,
                version=(latest or 0) + 1,
                content=body.content,
                note=body.note,
                author=body.author,
                created_at=now,
            )
            session.add(row)
            session.add(
                PolicyEventRow(
                    name=name,
                    version=row.version,
                    action="created",
                    author=body.author,
                    note=body.note,
                    at=now,
                )
            )
            try:
                session.commit()
            except IntegrityError:
                session.rollback()
                continue
            policy = session.get(PolicyRow, name)
            return _version_view(row, policy.active_version if policy else None)
    raise HTTPException(status_code=409, detail="concurrent upload; please retry")


@router.get("/policies/{name}/versions", dependencies=[Depends(_read_guard(POLICIES))])
def pro_policy_versions(name: str) -> dict[str, Any]:
    _check_name(name)
    if demo_mod.demo_mode():
        if name != "default":
            raise HTTPException(status_code=404, detail="policy not found")
        versions = _with_diffs(_demo_versions(datetime.now(UTC)))
        return {"demo": True, "name": name, "note": ACTIVATION_NOTE, "versions": versions[::-1]}
    with Session(engine()) as session:
        policy = session.get(PolicyRow, name)
        if policy is None:
            raise HTTPException(status_code=404, detail="policy not found")
        rows = session.scalars(
            select(PolicyVersionRow)
            .where(PolicyVersionRow.name == name)
            .order_by(PolicyVersionRow.version)
        ).all()
        versions = _with_diffs(
            [{**_version_view(r, policy.active_version), "content": r.content} for r in rows]
        )
    return {
        "demo": False,
        "name": name,
        "active_version": policy.active_version,
        "note": ACTIVATION_NOTE,
        "versions": versions[::-1],
    }


class ActivateRequest(BaseModel):
    note: str = Field(default="", max_length=500)
    author: str = Field(default="", max_length=80)


@router.post("/policies/{name}/activate/{version}", dependencies=[Depends(_write_guard(POLICIES))])
def pro_policy_activate(
    name: str, version: int, body: ActivateRequest | None = None
) -> dict[str, Any]:
    """Record ``version`` as active (also how a rollback is done). Does not reload the proxy."""
    _check_name(name)
    body = body or ActivateRequest()
    with Session(engine()) as session:
        policy = session.get(PolicyRow, name)
        exists = session.scalar(
            select(func.count(PolicyVersionRow.id)).where(
                PolicyVersionRow.name == name, PolicyVersionRow.version == version
            )
        )
        if policy is None or not exists:
            raise HTTPException(status_code=404, detail="policy version not found")
        policy.active_version = version
        session.add(
            PolicyEventRow(
                name=name,
                version=version,
                action="activated",
                author=body.author,
                note=body.note,
                at=datetime.now(UTC),
            )
        )
        session.commit()
        return {**_summary(session, policy), "note": ACTIVATION_NOTE}


# --- reports --------------------------------------------------------------------

_PERIOD_DAYS = {"week": 7, "month": 30}


def _window(period: str, end: date) -> tuple[date, datetime, datetime]:
    start = end - timedelta(days=_PERIOD_DAYS[period] - 1)
    since = datetime(start.year, start.month, start.day, tzinfo=UTC)
    return start, since, since + timedelta(days=_PERIOD_DAYS[period])


def _policy_changes(since: datetime, until: datetime) -> list[dict[str, Any]]:
    if demo_mod.demo_mode():
        now = datetime.now(UTC)
        events = [
            {
                "name": "default",
                "version": v["version"],
                "action": action,
                "author": "demo",
                "note": v["note"],
                "at": v["created_at"],
            }
            for v in _demo_versions(now)
            for action in ("created", "activated")
            if v["version"] == 2 or action == "created"
        ]
        return [e for e in events if since <= datetime.fromisoformat(e["at"]) < until]
    with Session(engine()) as session:
        rows = session.scalars(
            select(PolicyEventRow)
            .where(PolicyEventRow.at >= since, PolicyEventRow.at < until)
            .order_by(PolicyEventRow.at)
        ).all()
        return [
            {
                "name": r.name,
                "version": r.version,
                "action": r.action,
                "author": r.author,
                "note": r.note,
                "at": _iso(r.at),
            }
            for r in rows
        ]


def build_report(audit: AuditStore, period: str, end: date) -> dict[str, Any]:
    """Aggregate one window of decisions. ``untrusted`` = the gateway recorded an untrusted
    span behind at least one argument (a non-empty ``reasons`` list)."""
    start, since, until = _window(period, end)
    verdicts: Counter[str] = Counter()
    per_tool: dict[str, Counter[str]] = {}
    days = {(start + timedelta(days=i)).isoformat(): Counter() for i in range(_PERIOD_DAYS[period])}
    filters = HistoryFilters(None, None, None, since, until, None)
    seen = 0
    after: tuple[datetime, str] | None = None
    total = 0
    while seen < REPORT_MAX_ROWS:
        rows, total, nxt = _page(audit, filters, PAGE_SIZE, after)
        for d in rows:
            verdict = d.decision.value
            verdicts[verdict] += 1
            tool = per_tool.setdefault(d.tool, Counter())
            tool["calls"] += 1
            tool[verdict] += 1
            if d.risk_tier.value == "HIGH":
                tool["high_risk"] += 1
            day = days.get((_utc(d.created_at) or since).date().isoformat())
            if day is not None:
                day["total"] += 1
                day[verdict] += 1
                if d.reasons:
                    day["untrusted"] += 1
        seen += len(rows)
        if nxt is None:
            break
        after = _decode_cursor(nxt)
    risky = [
        {
            "tool": name,
            "calls": c["calls"],
            "blocked": c["BLOCK"],
            "confirmed": c["CONFIRM"],
            "high_risk_calls": c["high_risk"],
        }
        for name, c in per_tool.items()
        if c["BLOCK"] + c["CONFIRM"] + c["high_risk"] > 0
    ]
    risky.sort(key=lambda t: (-(t["blocked"] + t["confirmed"]), -t["high_risk_calls"], t["tool"]))
    return {
        "demo": demo_mod.demo_mode(),
        "period": period,
        "start": start.isoformat(),
        "end": end.isoformat(),
        "generated_at": datetime.now(UTC).isoformat(),
        "truncated": total > seen,
        "totals": {
            "decisions": seen,
            "allowed": verdicts["ALLOW"],
            "confirmed": verdicts["CONFIRM"],
            "blocked": verdicts["BLOCK"],
        },
        "top_risky_tools": risky[:10],
        "untrusted_trend": [
            {
                "date": day,
                "decisions": c["total"],
                "untrusted": c["untrusted"],
                "blocked": c["BLOCK"],
                "confirmed": c["CONFIRM"],
            }
            for day, c in days.items()
        ],
        "policy_changes": _policy_changes(since, until),
        "definitions": {
            "untrusted": "decisions where an argument traced back to an untrusted span",
        },
    }


def report_markdown(r: dict[str, Any]) -> str:
    t = r["totals"]
    lines = [
        f"# AgentTaint {r['period']} report",
        "",
        f"Window: {r['start']} to {r['end']} (UTC, inclusive)",
        "",
        "## Decisions",
        "",
        f"- Total: {t['decisions']}",
        f"- Allowed: {t['allowed']}",
        f"- Confirmed: {t['confirmed']}",
        f"- Blocked: {t['blocked']}",
    ]
    if r["truncated"]:
        lines.append(f"- Note: only the newest {t['decisions']} decisions were counted.")
    lines += ["", "## Top risky tools", ""]
    if r["top_risky_tools"]:
        lines += [
            "| Tool | Calls | Blocked | Confirmed | High-risk calls |",
            "|---|---|---|---|---|",
        ]
        lines += [
            f"| {_md(x['tool'])} | {x['calls']} | {x['blocked']} | {x['confirmed']} "
            f"| {x['high_risk_calls']} |"
            for x in r["top_risky_tools"]
        ]
    else:
        lines.append("None in this period.")
    lines += ["", "## Untrusted influence by day", ""]
    lines += ["| Date | Decisions | Untrusted | Blocked | Confirmed |", "|---|---|---|---|---|"]
    lines += [
        f"| {d['date']} | {d['decisions']} | {d['untrusted']} | {d['blocked']} | {d['confirmed']} |"
        for d in r["untrusted_trend"]
    ]
    lines += ["", f"Untrusted: {r['definitions']['untrusted']}.", "", "## Policy changes", ""]
    if r["policy_changes"]:
        lines += [
            f"- {c['at']}: {_md(c['name'])} v{c['version']} {c['action']}"
            + (f" by {_md(c['author'])}" if c["author"] else "")
            + (f" ({_md(c['note'])})" if c["note"] else "")
            for c in r["policy_changes"]
        ]
    else:
        lines.append("None in this period.")
    return "\n".join(lines) + "\n"


def _md(text: str) -> str:
    """Keep user-supplied text from breaking out of a table cell or list line."""
    return re.sub(r"\s*[\r\n|]+\s*", " ", str(text)).strip()


def report_csv(r: dict[str, Any]) -> str:
    rows: list[dict[str, Any]] = []

    def add(section: str, key: str, value: Any, detail: str = "") -> None:
        rows.append(
            {
                "section": section,
                "key": _csv_cell(key),
                "value": _csv_cell(value),
                "detail": _csv_cell(detail),
            }
        )

    for label, value in r["totals"].items():
        add("totals", label, value)
    for x in r["top_risky_tools"]:
        add(
            "top_risky_tools",
            x["tool"],
            x["blocked"] + x["confirmed"],
            f"calls={x['calls']} blocked={x['blocked']} confirmed={x['confirmed']} "
            f"high_risk={x['high_risk_calls']}",
        )
    for d in r["untrusted_trend"]:
        add(
            "untrusted_trend",
            d["date"],
            d["untrusted"],
            f"decisions={d['decisions']} blocked={d['blocked']} confirmed={d['confirmed']}",
        )
    for c in r["policy_changes"]:
        add("policy_changes", f"{c['name']} v{c['version']}", c["action"], f"{c['at']} {c['note']}")
    return _csv_text(["section", "key", "value", "detail"], rows)


@router.get("/reports", response_model=None, dependencies=[Depends(_read_guard(REPORTS))])
def pro_report(
    period: str = Query(default="week", pattern="^(week|month)$"),
    end: Annotated[date | None, Query()] = None,
    format: str = Query(default="json", pattern="^(json|md|csv)$"),
) -> dict[str, Any] | PlainTextResponse:
    report = build_report(get_state().audit, period, end or datetime.now(UTC).date())
    if format == "md":
        return PlainTextResponse(
            report_markdown(report),
            media_type="text/markdown",
            headers={"Content-Disposition": f"attachment; filename=agenttaint-{period}-report.md"},
        )
    if format == "csv":
        return PlainTextResponse(
            report_csv(report),
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename=agenttaint-{period}-report.csv"},
        )
    return report
