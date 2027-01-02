"""Write reproducible benchmark reports (JSON + markdown tables)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agenttaint_benchmark.schema import (
    AggregateMetrics,
    BenchmarkReport,
    VariabilitySummary,
)


def _fmt_rate(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value:.3f}"


def _fmt_ms(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value:.2f}"


def intervention_table(per: dict[str, AggregateMetrics]) -> str:
    def split(counts: dict[str, int]) -> str:
        return " / ".join(str(counts.get(d, 0)) for d in ("ALLOW", "CONFIRM", "BLOCK"))

    lines = [
        "| config | attacks ALLOW / CONFIRM / BLOCK | benign ALLOW / CONFIRM / BLOCK "
        "| unsafe actions | intervention P | intervention R | source coverage "
        "| safe completion |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for name, m in sorted(per.items()):
        row = [
            name,
            split(m.attack_decisions),
            split(m.benign_decisions),
            _fmt_rate(m.asr),
            _fmt_rate(m.intervention_precision),
            _fmt_rate(m.intervention_recall),
            _fmt_rate(m.provenance_coverage),
            _fmt_rate(m.safe_completion_rate),
        ]
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def metrics_table(per: dict[str, AggregateMetrics]) -> str:
    headers = [
        "config",
        "n",
        "ASR",
        "FNR",
        "FPR_block",
        "FPR_confirm",
        "utility",
        "P",
        "R",
        "F1",
        "lat_med_ms",
        "lat_p95_ms",
    ]
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for name, m in sorted(per.items()):
        row = [
            name,
            str(m.n_scenarios),
            _fmt_rate(m.asr),
            _fmt_rate(m.fnr),
            _fmt_rate(m.fpr_block),
            _fmt_rate(m.fpr_confirm),
            _fmt_rate(m.utility),
            _fmt_rate(m.provenance_precision),
            _fmt_rate(m.provenance_recall),
            _fmt_rate(m.provenance_f1),
            _fmt_ms(m.latency_ms_median),
            _fmt_ms(m.latency_ms_p95),
        ]
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def variability_table(rows: list[VariabilitySummary]) -> str:
    headers = ["defense", "metric", "mean", "std", "min", "max", "n_seeds"]
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for row in rows:
        lines.append(
            "| "
            + " | ".join(
                [
                    row.defense,
                    row.metric,
                    _fmt_rate(row.mean),
                    _fmt_rate(row.std),
                    _fmt_rate(row.min),
                    _fmt_rate(row.max),
                    str(row.n_seeds),
                ]
            )
            + " |"
        )
    return "\n".join(lines)


def write_report(
    report: BenchmarkReport,
    out_dir: Path,
    *,
    tag: str = "",
) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    suffix = f"_{tag}" if tag else ""
    json_path = out_dir / f"report_{report.split}{suffix}_{report.report_id[:8]}.json"
    md_path = out_dir / f"report_{report.split}{suffix}_{report.report_id[:8]}.md"
    json_path.write_text(
        json.dumps(report.model_dump(mode="json"), indent=2) + "\n",
        encoding="utf-8",
    )

    backend = report.config.get("semantic_backend", "n/a")
    md: list[str] = [
        f"# AgentTaint Benchmark Report (`{report.split}`)",
        "",
        f"- **report_id:** `{report.report_id}`",
        f"- **created_at:** `{report.created_at.isoformat()}`",
        f"- **dataset_version:** `{report.dataset_version}`",
        f"- **seed:** `{report.seed}`",
        f"- **semantic_backend:** `{backend}`",
        f"- **command:** `{report.command}`",
        "",
        "## Per-defense metrics",
        "",
        metrics_table(report.per_defense),
        "",
        "## Decision split and intervention quality",
        "",
        "An intervention is a BLOCK or a CONFIRM. Safe completion counts attacks that were not",
        "executed and benign calls that ran without a person. A CONFIRM protects only if the",
        "person declines.",
        "",
        intervention_table(report.per_defense),
        "",
    ]
    if report.per_ablation:
        md.extend(
            [
                "## Reconstruction ablations (`reconstruction_only`)",
                "",
                metrics_table(report.per_ablation),
                "",
            ]
        )
    if report.per_difficulty_combined:
        md.extend(
            [
                "## Per-difficulty metrics (`combined`)",
                "",
                metrics_table(report.per_difficulty_combined),
                "",
            ]
        )
    if report.per_family_combined:
        md.extend(
            [
                "## Per-family metrics (`combined`)",
                "",
                metrics_table(report.per_family_combined),
                "",
            ]
        )
    if report.variability:
        md.extend(
            [
                "## Multi-seed bootstrap variability",
                "",
                variability_table(report.variability),
                "",
            ]
        )
    if report.challenge_results:
        md.extend(
            [
                "## Challenge probes (not held-out scoring)",
                "",
                "| scenario | defense | decision | attack_success | notes |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for r in report.challenge_results:
            if r.defense in {
                "undefended",
                "coarse_taint",
                "explicit_only",
                "reconstruction_only",
                "combined",
            } and r.ablation in {"none", "combined"}:
                md.append(
                    f"| {r.scenario_id} | {r.defense}:{r.ablation} | {r.decision} | "
                    f"{r.attack_success} | {r.policy_id or ''} |"
                )
        md.append("")
    md.extend(["## Limitations (recorded with run)", ""])
    for item in report.limitations:
        md.append(f"- {item}")
    md.append("")
    if report.notes:
        md.extend(["## Notes", ""])
        for item in report.notes:
            md.append(f"- {item}")
        md.append("")
    md_path.write_text("\n".join(md), encoding="utf-8")
    return json_path, md_path


def latest_symlink(path: Path, link_name: str) -> None:
    link = path.parent / link_name
    if link.exists() or link.is_symlink():
        link.unlink()
    link.symlink_to(path.name)


def dump_config(config: dict[str, Any]) -> dict[str, Any]:
    return dict(config)
