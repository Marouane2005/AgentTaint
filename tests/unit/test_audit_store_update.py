"""Write-ahead audit: AuditStore.update upserts the row for an existing call_id."""

from __future__ import annotations

import pytest
from agenttaint_core.schemas import DecisionOutcome, RiskTier, ToolCallDecision

pytest.importorskip("sqlalchemy")
from agenttaint_audit.store import AuditStore  # noqa: E402


def _decision(**kw: object) -> ToolCallDecision:
    base: dict[str, object] = {
        "call_id": "call-1",
        "tool": "email.send",
        "risk_tier": RiskTier.HIGH,
        "arguments_hash": "h",
        "decision": DecisionOutcome.ALLOW,
        "explanation": "ALLOW (forwarding)",
    }
    base.update(kw)
    return ToolCallDecision(**base)  # type: ignore[arg-type]


def test_update_replaces_the_pending_row_instead_of_duplicating_it() -> None:
    store = AuditStore()
    store.record(_decision())
    store.update(_decision(decision=DecisionOutcome.BLOCK, policy_id="backend-error"))
    rows = store.list_decisions()
    assert len(rows) == 1
    assert rows[0].decision == DecisionOutcome.BLOCK and rows[0].policy_id == "backend-error"
    assert store.count_by_decision() == {"BLOCK": 1}


def test_update_inserts_when_no_pending_row_exists() -> None:
    store = AuditStore()
    store.update(_decision(call_id="fresh"))
    assert store.get("fresh") is not None


def _search(store: AuditStore, q: str) -> set[str]:
    rows, total = store.query_decisions(q=q)
    assert total == len(rows)
    return {r.call_id for r in rows}


def test_search_matches_underscores_literally() -> None:
    store = AuditStore()
    store.record(_decision(call_id="c1", agent_id="agent_a"))
    store.record(_decision(call_id="c2", agent_id="agentxa"))
    store.record(_decision(call_id="c3", agent_id="agenta"))
    # "_" used to be stripped (so "agent_a" searched for "agenta"); unescaped it
    # would be a single-character wildcard and also match "agentxa".
    assert _search(store, "agent_a") == {"c1"}
    assert _search(store, "AGENT_A") == {"c1"}


def test_search_treats_percent_and_backslash_literally() -> None:
    store = AuditStore()
    store.record(_decision(call_id="c1", explanation="limit 100% reached"))
    store.record(_decision(call_id="c2", explanation="path C:\\temp"))
    store.record(_decision(call_id="c3", explanation="nothing special"))
    assert _search(store, "%") == {"c1"}
    assert _search(store, "100%") == {"c1"}
    assert _search(store, "C:\\temp") == {"c2"}


def test_keyset_cursor_pages_without_gaps_or_repeats_across_ties_and_new_rows() -> None:
    from datetime import UTC, datetime, timedelta

    store = AuditStore()
    base = datetime(2026, 1, 1, tzinfo=UTC)
    for i in range(7):
        # Pairs share a timestamp, so call_id has to break the tie.
        store.record(_decision(call_id=f"c{i}", created_at=base + timedelta(seconds=i // 2)))
    seen: list[str] = []
    after = None
    while True:
        rows, total = store.query_decisions(limit=3, after=after)
        assert total in {7, 8}  # the cursor narrows the page, never the total
        seen += [r.call_id for r in rows]
        if len(rows) < 3:
            break
        if not seen[3:]:
            # A newer decision arriving between pages must not shift the next page.
            store.record(_decision(call_id="new", created_at=base + timedelta(days=1)))
        after = (rows[-1].created_at, rows[-1].call_id)
    assert seen == ["c6", "c5", "c4", "c3", "c2", "c1", "c0"]
    asc, _ = store.query_decisions(limit=10, order="asc", after=(base, "c1"))
    assert [r.call_id for r in asc][:2] == ["c2", "c3"]
