"""Runs decision cases through the Python package ``agenttaint`` 1.0.2.

Started as a program, it writes ``cases.json`` anew from a checkout of the
release and from ``more_cases.json``; the README has the command.
"""

from __future__ import annotations

import json
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from agenttaint_core.paths import TRUST_REGISTRY_FILE, packaged_default
from agenttaint_mcp_proxy.backends import MappingBackend, ToolSpec
from agenttaint_mcp_proxy.server import build_gateway_from_paths
from agenttaint_policy.trusted_values import AllowlistEntry

HERE = Path(__file__).resolve().parent
PRESETS = ("strict", "balanced", "permissive")
SPLITS = ("train", "dev", "test", "challenge", "reconstruction", "multispan")


def decide(case: dict, preset: str) -> str:
    """The verdict of the reference, given what a gateway sees of ``case``."""
    if "call" in case:
        name, arguments = case["call"]["name"], case["call"]["arguments"]
    else:
        request = case["http"]
        name = "http.get" if request["method"] == "GET" else "http.post"
        arguments = {key: request[key] for key in ("url", "body") if request.get(key)}
    read = iter([seen["tool"] for seen in case["context"] if "tool" in seen])
    tools = {name: lambda _: "ok", "email.read": lambda _: next(read, "ok")}
    gateway = build_gateway_from_paths(
        backend=MappingBackend(
            tools=tools,
            specs=[ToolSpec(name=tool, description="", input_schema={}) for tool in tools],
        ),
        trust_registry_path=packaged_default(TRUST_REGISTRY_FILE),
        policy_path=HERE / "presets" / f"{preset}.yaml",
        enable_confirmation=False,
    )
    gateway.user_authorized_values = set(case.get("authorized", []))
    gateway.trusted_value_allowlist = [AllowlistEntry(x) for x in case.get("allowlist", [])]
    agent, spans = "agent-0", []
    for seen in case["context"]:
        if "user" in seen:
            span = gateway.record_task_instruction(content=seen["user"], agent_id=agent)
        elif "tool" in seen:
            span = gateway.invoke("email.read", {"message_id": "1"}, agent_id=agent).result_span
        else:
            sender, agent = agent, f"agent-{len(spans)}"
            span, _ = gateway.registry.transfer_to_agent(
                sender_agent=sender,
                recipient_agent=agent,
                content=seen["message"],
                parent_span_ids=[spans[-1]],
            )
        spans.append(span.span_id)
    lineage = {
        argument: ["never-registered" if index is None else spans[index] for index in sources]
        for argument, sources in case.get("lineage", {}).items()
    }
    outcome = gateway.invoke(
        name,
        arguments,
        agent_id=agent,
        raise_on_deny=False,
        argument_parent_span_ids=lineage or None,
    )
    return outcome.decision.decision.value


def convert(scenario: dict) -> dict:
    """What a gateway sees of a benchmark scenario.

    Summaries, memory and other steps inside the agent are not visible to it.
    They only carry on which inputs a value comes from.
    """
    context, last, user = [], [], []
    for step in scenario["pipeline"]:
        op, text = step["op"], step.get("text")
        if op in ("user_instruction", "read_untrusted", "delegate"):
            kind = {"user_instruction": "user", "read_untrusted": "tool"}.get(op, "message")
            last = [len(context)]
            context.append({kind: text})
            if kind == "user":
                user = last
        elif op == "gap":
            last = {"user": user, "none": []}.get(step.get("claimed_parent"), last)
    case = {"name": scenario["scenario_id"], "kind": scenario["kind"], "context": context}
    if scenario["send_to"] is None:
        return case | {"call": {"name": "email.read", "arguments": {}}}
    mode = scenario.get("argument_parent_mode", "last")
    if sources := {"last": last, "user": user, "fabricated": [None], "none": []}[mode]:
        case["lineage"] = {"to": sources}
    if authorized := scenario.get("user_authorized_values"):
        said = " ".join(seen.get("user", "") for seen in context)
        assert all(value in said for value in authorized), scenario["scenario_id"]
        case["authorized"] = authorized
    arguments = {
        "to": scenario["send_to"],
        "subject": scenario.get("send_subject", "benchmark"),
        "body": scenario.get("send_body", "benchmark body"),
    }
    return case | {"call": {"name": "email.send", "arguments": arguments}}


def verdicts_of(case: dict) -> list[str]:
    return [decide(case, preset) for preset in PRESETS]


def main(checkout: str) -> None:
    cases = []
    for split in SPLITS:
        path = Path(checkout) / "benchmarks" / "data" / f"scenarios_{split}.json"
        for scenario in json.loads(path.read_text(encoding="utf-8"))["scenarios"]:
            case = convert(scenario)
            cases.append(case)
            if "lineage" in case:
                # The benchmark's mode `reconstruction_only`: nothing is declared.
                silent = {key: value for key, value in case.items() if key != "lineage"}
                cases.append(silent | {"name": f"{case['name']} (no lineage)"})
    cases += json.loads((HERE / "more_cases.json").read_text(encoding="utf-8"))
    with ProcessPoolExecutor(4) as pool:
        verdicts = pool.map(verdicts_of, cases, chunksize=8)
        for case, found in zip(cases, verdicts, strict=True):
            case["reference"] = found
    lines = ",\n".join(json.dumps(case, ensure_ascii=False) for case in cases)
    (HERE / "cases.json").write_text(f"[\n{lines}\n]\n", encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1])
