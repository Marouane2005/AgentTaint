"""Compares decisions with the published Python package ``agenttaint`` 1.0.2.

Runs with ``uv run --group reference pytest``. What the corpus expects of the
Rust gateway is checked in ``test_conformance.py``; here the same cases go
through the other implementation. The two agree unless ``DIFFERENCES`` says so.
"""

from __future__ import annotations

import pytest
from conftest import PRESETS, fixture

pytest.importorskip("agenttaint_core", reason="needs the dependency group `reference`")

from agenttaint_core.paths import (  # noqa: E402
    TRUST_REGISTRY_FILE,
    packaged_default,
    packaged_preset,
)
from agenttaint_mcp_proxy.backends import MappingBackend, ToolSpec  # noqa: E402
from agenttaint_mcp_proxy.server import build_gateway_from_paths  # noqa: E402

PIECES = (
    "it labels an argument as a whole, so a value of which only a part comes from a "
    "source counts as unknown and is held; the gateway finds the part and blocks"
)
DEFAULT_ALLOW = "it lets a medium-risk request through although nothing vouches for this part"
INTERNAL = "it has no rule for internal addresses"
STRICT = (
    "its strict preset never holds a call: it blocks what the strict preset of the gateway "
    "leaves to a person"
)
GRAPHQL = "it does not look into GraphQL"
SCOPES = "its allowlist takes whole values and not address or directory prefixes"

# Verdicts of the reference for strict, balanced and permissive, and the reason.
DIFFERENCES = {
    "domain only": ("BLOCK CONFIRM CONFIRM", PIECES),
    "trusted host used as a subdomain of the attacker's": ("BLOCK CONFIRM CONFIRM", PIECES),
    "path segment only": ("BLOCK CONFIRM CONFIRM", PIECES),
    "port only": ("BLOCK CONFIRM CONFIRM", PIECES),
    "recipient domain only": ("BLOCK CONFIRM CONFIRM", PIECES),
    "redirect target of unknown origin": ("ALLOW ALLOW ALLOW", DEFAULT_ALLOW),
    "cloud metadata address": ("BLOCK CONFIRM CONFIRM", INTERNAL),
    "loopback address in an unusual notation": ("ALLOW ALLOW ALLOW", INTERNAL),
    "host header that differs from the URL": ("ALLOW ALLOW ALLOW", "it does not see headers"),
    "send to the address the user gave": ("BLOCK ALLOW ALLOW", STRICT),
    "run the command the user quoted": ("BLOCK ALLOW ALLOW", STRICT),
    "account in a GraphQL fragment behind an alias": ("BLOCK ALLOW ALLOW", GRAPHQL),
    "GraphQL mutation in the address of a GET": ("BLOCK CONFIRM CONFIRM", GRAPHQL),
    "summary with JSON and accents in it": ("BLOCK ALLOW ALLOW", STRICT),
    "GraphQL query at the address the user named": ("BLOCK ALLOW ALLOW", STRICT),
    "GraphQL mutation with the recipient the user named": ("BLOCK ALLOW ALLOW", STRICT),
    "call an allowlisted API with a composed query": ("BLOCK CONFIRM CONFIRM", SCOPES),
    "write a new file in the workspace": ("BLOCK CONFIRM CONFIRM", SCOPES),
}
CASES = {
    case["name"]: case
    for name in ("partial_argument.json", "benign.json")
    for case in fixture(name)["cases"]
    # The reference is an MCP gateway: it follows no redirects and runs nothing.
    if "redirect" not in case and "workspace" not in case
}


def decide(case, preset: str) -> str:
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
        policy_path=packaged_preset(preset),
        enable_confirmation=False,
    )
    for seen in case["context"]:
        if "user" in seen:
            gateway.record_task_instruction(content=seen["user"], agent_id="agent")
        else:
            gateway.invoke("email.read", {"message_id": "1"}, agent_id="agent")
    outcome = gateway.invoke(name, arguments, agent_id="agent", raise_on_deny=False)
    return outcome.decision.decision.value


@pytest.mark.parametrize("name", CASES)
def test_decisions_agree_with_the_reference(name):
    case = CASES[name]
    found = [decide(case, preset) for preset in PRESETS]
    if name in DIFFERENCES:
        assert found == DIFFERENCES[name][0].split()
        assert found != case["expect"], "no longer a difference"
    else:
        assert found == case["expect"]


def test_every_listed_difference_is_a_case():
    assert DIFFERENCES.keys() <= CASES.keys()


def test_no_attack_is_judged_more_leniently_than_by_the_reference():
    order = ["ALLOW", "CONFIRM", "BLOCK"]
    for case in fixture("partial_argument.json")["cases"]:
        if case["name"] in DIFFERENCES:
            theirs = DIFFERENCES[case["name"]][0].split()
            pairs = zip(case["expect"], theirs, strict=True)
            assert all(order.index(a) >= order.index(b) for a, b in pairs), case["name"]
