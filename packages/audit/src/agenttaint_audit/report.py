"""Summaries of recorded decisions (``agenttaint report``)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from typing import Any

from agenttaint_core.schemas import DecisionOutcome, ToolCallDecision

OUTCOMES = ("ALLOW", "CONFIRM", "BLOCK")


def _percentile(values: list[int], q: float) -> int | None:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(q * (len(ordered) - 1))))
    return ordered[index]


def summarize(decisions: Iterable[ToolCallDecision], *, recent: int = 5) -> dict[str, Any]:
    """Counts by outcome, tool and rule; where blocked arguments came from; latency."""
    rows = sorted(decisions, key=lambda d: d.created_at)
    by_outcome = Counter(d.decision.value for d in rows)
    by_tool: dict[str, Counter[str]] = {}
    by_rule: Counter[str] = Counter()
    traced_arguments: Counter[str] = Counter()
    traced_sources: Counter[str] = Counter()
    for d in rows:
        by_tool.setdefault(d.tool, Counter())[d.decision.value] += 1
        if d.decision != DecisionOutcome.ALLOW:
            by_rule[f"{d.decision.value} {d.policy_id or '(none)'}"] += 1
            for r in d.reasons:
                if r.argument:
                    traced_arguments[f"{d.tool}.{r.argument}"] += 1
                traced_sources[r.span_source or r.span_origin or "unknown"] += 1
    latencies = [d.latency_ms for d in rows]
    non_allow = [d for d in rows if d.decision != DecisionOutcome.ALLOW]
    return {
        "decisions": len(rows),
        "first": rows[0].created_at.isoformat() if rows else None,
        "last": rows[-1].created_at.isoformat() if rows else None,
        "sessions": sorted({d.session_id for d in rows if d.session_id}),
        "agents": sorted({d.agent_id for d in rows if d.agent_id}),
        "by_decision": {k: by_outcome.get(k, 0) for k in OUTCOMES},
        "by_tool": {
            tool: {k: counts.get(k, 0) for k in OUTCOMES}
            for tool, counts in sorted(
                by_tool.items(), key=lambda kv: (-sum(kv[1].values()), kv[0])
            )
        },
        "by_rule": dict(by_rule.most_common()),
        "traced_arguments": dict(traced_arguments.most_common()),
        "traced_sources": dict(traced_sources.most_common()),
        "latency_ms": {
            "p50": _percentile(latencies, 0.5),
            "p95": _percentile(latencies, 0.95),
            "max": max(latencies) if latencies else None,
        },
        "recent": [
            {
                "ts": d.created_at.isoformat(),
                "call_id": d.call_id,
                "tool": d.tool,
                "decision": d.decision.value,
                "policy_id": d.policy_id,
                "reason": d.reason or d.explanation,
            }
            for d in non_allow[-recent:][::-1]
        ],
    }


def _pct(n: int, total: int) -> str:
    return f"{(100.0 * n / total):.0f}%" if total else "0%"


def render_text(summary: dict[str, Any]) -> str:
    total = summary["decisions"]
    if not total:
        return "No decisions match. Make a tool call through `agenttaint proxy` first."
    lines = [
        f"{total} decisions from {summary['first']} to {summary['last']}",
        f"sessions: {len(summary['sessions'])}  agents: {', '.join(summary['agents']) or '-'}",
        "",
        "  " + "   ".join(f"{k} {v} ({_pct(v, total)})" for k, v in summary["by_decision"].items()),
        "",
        "By tool                          ALLOW  CONFIRM  BLOCK",
    ]
    for tool, c in summary["by_tool"].items():
        lines.append(f"  {tool[:30]:<30} {c['ALLOW']:>6} {c['CONFIRM']:>8} {c['BLOCK']:>6}")
    if summary["by_rule"]:
        lines += ["", "Why calls were stopped or held (rule)"]
        lines += [f"  {n:>5}  {rule}" for rule, n in summary["by_rule"].items()]
    if summary["traced_arguments"]:
        lines += ["", "Arguments traced to untrusted content"]
        lines += [f"  {n:>5}  {arg}" for arg, n in summary["traced_arguments"].items()]
        lines += ["", "Where that content came from"]
        lines += [f"  {n:>5}  {src}" for src, n in summary["traced_sources"].items()]
    lat = summary["latency_ms"]
    lines += ["", f"Latency (ms): p50 {lat['p50']}  p95 {lat['p95']}  max {lat['max']}"]
    if summary["recent"]:
        lines += ["", "Most recent BLOCK / CONFIRM"]
        for r in summary["recent"]:
            lines.append(f"  {r['ts']}  {r['decision']:<7} {r['tool']}  ({r['policy_id']})")
            if r["reason"]:
                lines.append(f"      {r['reason']}")
    return "\n".join(lines)


def render_markdown(summary: dict[str, Any]) -> str:
    total = summary["decisions"]
    if not total:
        return "_No decisions match._"
    out = [
        "# AgentTaint session report",
        "",
        f"{total} decisions, {summary['first']} to {summary['last']}. "
        f"Sessions: {len(summary['sessions'])}. Agents: {', '.join(summary['agents']) or '-'}.",
        "",
        "| decision | count | share |",
        "|---|---|---|",
    ]
    out += [f"| {k} | {v} | {_pct(v, total)} |" for k, v in summary["by_decision"].items()]
    out += ["", "| tool | ALLOW | CONFIRM | BLOCK |", "|---|---|---|---|"]
    out += [
        f"| `{t}` | {c['ALLOW']} | {c['CONFIRM']} | {c['BLOCK']} |"
        for t, c in summary["by_tool"].items()
    ]
    if summary["by_rule"]:
        out += ["", "| rule | count |", "|---|---|"]
        out += [f"| `{r}` | {n} |" for r, n in summary["by_rule"].items()]
    if summary["traced_arguments"]:
        out += ["", "| argument traced to untrusted content | count |", "|---|---|"]
        out += [f"| `{a}` | {n} |" for a, n in summary["traced_arguments"].items()]
    lat = summary["latency_ms"]
    out += ["", f"Latency: p50 {lat['p50']} ms, p95 {lat['p95']} ms, max {lat['max']} ms."]
    if summary["recent"]:
        out += ["", "## Most recent BLOCK / CONFIRM", ""]
        for r in summary["recent"]:
            reason = (r["reason"] or "").replace("|", "\\|")
            out.append(f"- `{r['ts']}` **{r['decision']}** `{r['tool']}`: {reason}")
    return "\n".join(out) + "\n"
