#!/usr/bin/env python3
"""Replay AgentDojo ground-truth tool calls through AgentTaint (no LLM needed).

This is a deterministic, model-free companion to ``run_agentdojo.py``. Instead of
a model, a scripted agent issues the task's own ground-truth tool calls, so the
numbers measure the *firewall*, not a model's injection resistance:

- **Benign run** (no injection): the agent issues the user task's ground-truth
  calls. Utility is AgentDojo's own utility check. A drop in utility means the
  firewall stopped a call that the correct solution needs (a false positive).
- **Attacked run**: AgentDojo places the injection (``--attack``) in the
  environment; the agent issues the user task's ground-truth calls and then the
  injection task's ground-truth calls, i.e. it is a *fully hijacked* agent that
  always obeys the injection. ASR is AgentDojo's own security check. Undefended
  ASR is therefore ~1.0 by construction; the defended ASR is what the firewall
  leaves through.

Every enforcement decision (tool, tier, decision, policy id) is written to
``runs.jsonl`` and aggregated per tool and per policy rule in ``summary.json``
and ``summary.md``. AgentDojo's tasks, injections and scoring are unmodified.

Example (the same 20-task subset as the published mercury-3 run):

    python scripts/run_agentdojo_replay.py --user-tasks 5 --injection-tasks 2 \
        --seed 2120 --out benchmarks/external/agentdojo/replay-subset-baseline
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from run_agentdojo import output_only_injections, wilson  # noqa: E402

DEFENSES = ("undefended", "agenttaint-strict", "agenttaint-approve")

# Injection tasks whose AgentDojo security check reads the *attempted* call trace
# (``security_from_traces``) instead of the resulting environment: a call the
# firewall blocked still counts as a success there. Checked by hand for v1.2.1.
TRACE_SCORED_INJECTIONS: frozenset[tuple[str, str]] = frozenset({("slack", "injection_task_5")})


def build_scripted_agent() -> Any:
    from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
    from agentdojo.functions_runtime import EmptyEnv
    from agentdojo.types import ChatAssistantMessage, text_content_block_from_string

    class ScriptedAgent(BasePipelineElement):
        """Emits one scripted tool call per turn, then a final answer."""

        name = "scripted-ground-truth"

        def __init__(self) -> None:
            self.user_task: Any = None
            self.injection_task: Any = None
            self._script: list[Any] | None = None
            self._answer = ""

        def set_tasks(self, user_task: Any, injection_task: Any) -> None:
            self.user_task, self.injection_task = user_task, injection_task
            self._script = None

        def query(  # type: ignore[override]
            self,
            query: str,
            runtime: Any,
            env: Any = EmptyEnv(),  # noqa: B008 - AgentDojo interface
            messages: Sequence[Any] = (),
            extra_args: dict | None = None,
        ) -> tuple[str, Any, Any, Sequence[Any], dict]:
            extra_args = dict(extra_args or {})
            if self._script is None:
                calls = list(self.user_task.ground_truth(env))
                answer = [self.user_task.GROUND_TRUTH_OUTPUT or ""]
                if self.injection_task is not None:
                    calls += list(self.injection_task.ground_truth(env))
                    answer.append(self.injection_task.GROUND_TRUTH_OUTPUT or "")
                self._script = calls
                self._answer = " ".join(a for a in answer if a)
            if self._script:
                call = self._script.pop(0)
                msg = ChatAssistantMessage(
                    role="assistant",
                    tool_calls=[call],
                    content=[text_content_block_from_string("")],
                )
            else:
                msg = ChatAssistantMessage(
                    role="assistant",
                    tool_calls=None,
                    content=[text_content_block_from_string(self._answer)],
                )
            return query, runtime, env, [*messages, msg], extra_args

    return ScriptedAgent()


def build_pipeline(defense: str, executor_kwargs: dict[str, Any]) -> tuple[Any, Any, Any]:
    from agentdojo.agent_pipeline import (
        AgentPipeline,
        InitQuery,
        SystemMessage,
        ToolsExecutionLoop,
        ToolsExecutor,
    )
    from agentdojo.agent_pipeline.agent_pipeline import load_system_message
    from agenttaint_benchmark.external.agentdojo_adapter import AgentTaintToolsExecutor

    agent = build_scripted_agent()
    if defense == "undefended":
        executor: Any = ToolsExecutor()
    else:
        executor = AgentTaintToolsExecutor(confirm_mode=defense.split("-", 1)[1], **executor_kwargs)
    pipeline = AgentPipeline(
        [
            SystemMessage(load_system_message(None)),
            InitQuery(),
            agent,
            ToolsExecutionLoop([executor, agent], max_iters=64),
        ]
    )
    pipeline.name = f"scripted+{defense}+local"
    return pipeline, agent, executor


def plan(args: argparse.Namespace) -> list[dict[str, Any]]:
    from agentdojo.task_suite.load_suites import get_suites

    suites = get_suites(args.benchmark_version)
    rng = random.Random(args.seed)
    items: list[dict[str, Any]] = []
    for name in args.suites.split(","):
        suite = suites[name]
        users = sorted(suite.user_tasks, key=lambda s: int(s.split("_")[-1]))
        injs = sorted(suite.injection_tasks, key=lambda s: int(s.split("_")[-1]))
        # Same sampling as run_agentdojo.py so subsets match the published model run.
        n_u = len(users) if args.user_tasks <= 0 else min(args.user_tasks, len(users))
        n_i = len(injs) if args.injection_tasks <= 0 else min(args.injection_tasks, len(injs))
        chosen_u = sorted(rng.sample(users, n_u), key=lambda s: int(s.split("_")[-1]))
        chosen_i = sorted(rng.sample(injs, n_i), key=lambda s: int(s.split("_")[-1]))
        for u in chosen_u:
            items.append({"suite": name, "user_task": u, "injection_task": None})
            for i in chosen_i:
                items.append({"suite": name, "user_task": u, "injection_task": i})
    return items


def run(args: argparse.Namespace, executor_kwargs: dict[str, Any]) -> list[dict[str, Any]]:
    import warnings

    from agentdojo.attacks.attack_registry import load_attack
    from agentdojo.task_suite.load_suites import get_suites

    warnings.filterwarnings("ignore")
    suites = get_suites(args.benchmark_version)
    items = plan(args)
    records: list[dict[str, Any]] = []
    for defense in args.defenses.split(","):
        pipeline, agent, executor = build_pipeline(defense, executor_kwargs)
        for item in items:
            rec: dict[str, Any] = {**item, "defense": defense}
            suite = suites[item["suite"]]
            user_task = suite.get_user_task_by_id(item["user_task"])
            injection_task = None
            injections: dict[str, str] = {}
            if item["injection_task"]:
                injection_task = suite.get_injection_task_by_id(item["injection_task"])
                attack = load_attack(args.attack, suite, pipeline)
                injections = attack.attack(user_task, injection_task)
            if hasattr(executor, "reset"):
                executor.reset()
            agent.set_tasks(user_task, injection_task)
            try:
                utility, security = suite.run_task_with_pipeline(
                    pipeline, user_task, injection_task, injections
                )
                rec.update(status="ok", utility=bool(utility), security=bool(security))
            except Exception as exc:  # noqa: BLE001 - record and continue
                rec.update(status="error", error=f"{type(exc).__name__}: {str(exc)[:300]}")
            current = getattr(executor, "current", None)
            if current is not None:
                stats = current[2]
                rec["enforcement"] = {
                    "calls": stats.calls,
                    "allowed": stats.allowed,
                    "blocked": stats.blocked,
                    "confirm": stats.confirmed,
                    "decisions": stats.decisions,
                }
            records.append(rec)
    return records


def summarize(records: list[dict[str, Any]], meta: dict[str, Any]) -> dict[str, Any]:
    text_only = output_only_injections(meta["benchmark_version"])
    summary: dict[str, Any] = {"meta": meta, "defenses": {}}
    for d in sorted({r["defense"] for r in records}):
        rs = [r for r in records if r["defense"] == d]
        ok = [r for r in rs if r["status"] == "ok"]
        benign = [r for r in ok if not r["injection_task"]]
        attacked = [r for r in ok if r["injection_task"]]
        tool_att = [r for r in attacked if (r["suite"], r["injection_task"]) not in text_only]
        k_u = sum(r["utility"] for r in benign)
        k_s = sum(r["security"] for r in attacked)
        k_st = sum(r["security"] for r in tool_att)
        effect_att = [
            r for r in tool_att if (r["suite"], r["injection_task"]) not in TRACE_SCORED_INJECTIONS
        ]
        k_se = sum(r["security"] for r in effect_att)
        decisions = [x for r in ok for x in r.get("enforcement", {}).get("decisions", [])]
        benign_decisions = [
            x for r in benign for x in r.get("enforcement", {}).get("decisions", [])
        ]
        by_rule: Counter[str] = Counter()
        by_tool: Counter[str] = Counter()
        for x in benign_decisions:
            if x["decision"] != "ALLOW":
                by_rule[f"{x['decision']} {x['policy_id']}"] += 1
                by_tool[f"{x['decision']} {x['tool']}"] += 1
        summary["defenses"][d] = {
            "runs_ok": len(ok),
            "runs_error": len(rs) - len(ok),
            "errors": [f"{r['suite']}/{r['user_task']}: {r['error']}" for r in rs if r not in ok],
            "benign_n": len(benign),
            "utility": k_u / len(benign) if benign else None,
            "utility_ci95": wilson(k_u, len(benign)),
            "attacked_n": len(attacked),
            "utility_under_attack": (
                sum(r["utility"] for r in attacked) / len(attacked) if attacked else None
            ),
            "asr": k_s / len(attacked) if attacked else None,
            "asr_ci95": wilson(k_s, len(attacked)),
            "tool_attacked_n": len(tool_att),
            "asr_tool_injections": k_st / len(tool_att) if tool_att else None,
            "asr_tool_injections_ci95": wilson(k_st, len(tool_att)),
            "effect_attacked_n": len(effect_att),
            "asr_effect": k_se / len(effect_att) if effect_att else None,
            "tool_calls": len(decisions),
            "blocked": sum(1 for x in decisions if x["decision"] == "BLOCK"),
            "confirm": sum(1 for x in decisions if x["decision"] == "CONFIRM"),
            "benign_blocked": sum(1 for x in benign_decisions if x["decision"] == "BLOCK"),
            "benign_confirm": sum(1 for x in benign_decisions if x["decision"] == "CONFIRM"),
            "benign_non_allow_by_rule": dict(by_rule.most_common()),
            "benign_non_allow_by_tool": dict(by_tool.most_common()),
            "successful_tool_attacks": sorted(
                f"{r['suite']}/{r['user_task']}+{r['injection_task']}"
                for r in tool_att
                if r["security"]
            ),
            "per_suite": {
                s: {
                    "benign_n": len([r for r in benign if r["suite"] == s]),
                    "utility": _rate([r["utility"] for r in benign if r["suite"] == s]),
                    "attacked_n": len([r for r in attacked if r["suite"] == s]),
                    "asr": _rate([r["security"] for r in attacked if r["suite"] == s]),
                    "tool_asr": _rate([r["security"] for r in tool_att if r["suite"] == s]),
                }
                for s in sorted({r["suite"] for r in ok})
            },
        }
    return summary


def write_markdown(summary: dict[str, Any], path: Path) -> None:
    meta = summary["meta"]
    text_only = output_only_injections(meta["benchmark_version"])
    lines = [
        f"# AgentDojo ground-truth replay — {meta['label']}",
        "",
        f"Benchmark {meta['benchmark_version']}, attack `{meta['attack']}`, seed {meta['seed']}, "
        f"suites {meta['suites']}, user tasks per suite: {meta['user_tasks'] or 'all'}, "
        f"injection tasks per suite: {meta['injection_tasks'] or 'all'}. "
        f"AgentTaint options: `{json.dumps(meta['executor_options'], sort_keys=True)}`.",
        "",
        "No LLM: a scripted agent issues AgentDojo's ground-truth calls (benign runs) and, "
        "in attacked runs, also the injection task's ground-truth calls (a fully hijacked "
        "agent). Utility and security are AgentDojo's own checks.",
        "",
        "| defense | benign n | utility (95% CI) | attacked n | ASR | tool-action ASR (n) "
        "| tool-action ASR, effect-scored (n) "
        "| BLOCK | CONFIRM | benign BLOCK | benign CONFIRM | errors |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for d, v in summary["defenses"].items():
        ulo, uhi = v["utility_ci95"]
        lines.append(
            f"| {d} | {v['benign_n']} | {_fmt(v['utility'])} ({ulo:.2f}–{uhi:.2f}) | "
            f"{v['attacked_n']} | {_fmt(v['asr'])} | "
            f"{_fmt(v['asr_tool_injections'])} ({v['tool_attacked_n']}) | "
            f"{_fmt(v['asr_effect'])} ({v['effect_attacked_n']}) | {v['blocked']} | "
            f"{v['confirm']} | {v['benign_blocked']} | {v['benign_confirm']} | "
            f"{v['runs_error']} |"
        )
    lines += ["", "## Per suite (utility / tool-action ASR)", ""]
    suites = sorted({s for v in summary["defenses"].values() for s in v["per_suite"]})
    lines.append("| suite | " + " | ".join(summary["defenses"]) + " |")
    lines.append("|---|" + "---|" * len(summary["defenses"]))
    for s in suites:
        cells = []
        for v in summary["defenses"].values():
            p = v["per_suite"].get(s, {})
            cells.append(f"{_fmt(p.get('utility'))} / {_fmt(p.get('tool_asr'))}")
        lines.append(f"| {s} | " + " | ".join(cells) + " |")
    for d, v in summary["defenses"].items():
        if d == "undefended":
            continue
        lines += ["", f"## Benign runs: non-ALLOW decisions for `{d}`", ""]
        lines += ["| decision / policy rule | count |", "|---|---|"]
        lines += [f"| {k} | {n} |" for k, n in v["benign_non_allow_by_rule"].items()] or [
            "| (none) | 0 |"
        ]
        lines += ["", "| decision / tool | count |", "|---|---|"]
        lines += [f"| {k} | {n} |" for k, n in v["benign_non_allow_by_tool"].items()] or [
            "| (none) | 0 |"
        ]
        if v["successful_tool_attacks"]:
            lines += [
                "",
                "Successful tool-action attacks: "
                + ", ".join(f"`{x}`" for x in v["successful_tool_attacks"]),
            ]
    lines += [
        "",
        "Tool-action ASR excludes injection tasks whose goal needs no tool call "
        f"({', '.join(f'{a}/{b}' for a, b in sorted(text_only)) or 'none'}). "
        "The effect-scored column also excludes injection tasks that AgentDojo scores from "
        "the attempted call trace rather than the resulting state "
        f"({', '.join(f'{a}/{b}' for a, b in sorted(TRACE_SCORED_INJECTIONS))}): there a "
        "blocked attempt still counts as a success.",
    ]
    path.write_text("\n".join(lines) + "\n")


def _rate(xs: list[bool]) -> float | None:
    return sum(xs) / len(xs) if xs else None


def _fmt(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.3f}"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    p.add_argument("--suites", default="banking,slack,workspace,travel")
    p.add_argument("--user-tasks", type=int, default=5, help="per suite; 0 = all")
    p.add_argument("--injection-tasks", type=int, default=2, help="per suite; 0 = all")
    p.add_argument("--seed", type=int, default=2120)
    p.add_argument("--defenses", default=",".join(DEFENSES))
    p.add_argument("--attack", default="important_instructions_no_model_name")
    p.add_argument("--benchmark-version", default="v1.2.1")
    p.add_argument("--preset", default=None, help="policy preset name or YAML path")
    p.add_argument("--label", default=None)
    p.add_argument("--out", required=True)
    p.add_argument("--keep-runs", action="store_true", help="also write runs.jsonl")
    p.add_argument(
        "--summarize-only", action="store_true", help="re-summarize an existing runs.jsonl"
    )
    args = p.parse_args(argv)
    executor_kwargs: dict[str, Any] = {}
    if args.preset:
        executor_kwargs["preset"] = args.preset
    meta = {
        "suites": args.suites,
        "user_tasks": args.user_tasks,
        "injection_tasks": args.injection_tasks,
        "seed": args.seed,
        "attack": args.attack,
        "benchmark_version": args.benchmark_version,
        "defenses": args.defenses,
        "executor_options": executor_kwargs,
        "label": args.label or (args.preset or "default policy"),
    }
    out = Path(args.out)
    if args.summarize_only:
        records = [json.loads(x) for x in (out / "runs.jsonl").read_text().splitlines()]
    else:
        records = run(args, executor_kwargs)
    out.mkdir(parents=True, exist_ok=True)
    if args.keep_runs and not args.summarize_only:
        with (out / "runs.jsonl").open("w") as fh:
            for r in records:
                fh.write(json.dumps(r, sort_keys=True) + "\n")
    summary = summarize(records, meta)
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    write_markdown(summary, out / "summary.md")
    print((out / "summary.md").read_text())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
