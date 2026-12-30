"""Compares decisions with the published Python package ``agenttaint`` 1.0.2.

Runs with ``uv run --group reference pytest``. What the corpus expects of the
Rust gateway is checked in ``test_conformance.py``; here the same cases go
through the other implementation. The two agree unless ``DIFFERENCES`` says so.
The cases of the reference itself, in ``compat/agenttaint-python``, go through
both; ``differences.json`` there lists where they disagree.
"""

from __future__ import annotations

import json

import pytest
from conftest import PRESETS, fixture

pytest.importorskip("agenttaint_core", reason="needs the dependency group `reference`")

from agenttaint_core.paths import packaged_preset  # noqa: E402
from reference import HERE, decide  # noqa: E402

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
PREFIX = "it trusts all of an allowlisted prefix, also a path that untrusted content names"
STRICT_LIST = "its strict preset does not use the allowlist"
FOLDERS = "its allowlist takes address prefixes and domains, but no folders"

# Verdicts of the reference for strict, balanced and permissive, and the reason.
DIFFERENCES = {
    "domain only": ("BLOCK CONFIRM CONFIRM", PIECES),
    "trusted host used as a subdomain of the attacker's": ("BLOCK CONFIRM CONFIRM", PIECES),
    "path segment only": ("BLOCK CONFIRM CONFIRM", PIECES),
    "path segment under an allowlisted prefix": ("BLOCK ALLOW ALLOW", PREFIX),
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
    "call an allowlisted API with a composed query": ("BLOCK ALLOW ALLOW", STRICT_LIST),
    "write a new file in the workspace": ("BLOCK CONFIRM CONFIRM", FOLDERS),
}
CASES = {
    case["name"]: case
    for name in ("partial_argument.json", "benign.json")
    for case in fixture(name)["cases"]
    # The reference is an MCP gateway: it follows no redirects and runs nothing.
    if "redirect" not in case and "workspace" not in case
}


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


THEIRS = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
LISTED = {
    name: verdicts
    for difference in json.loads((HERE / "differences.json").read_text(encoding="utf-8")).values()
    for name, verdicts in difference["cases"].items()
}


@pytest.mark.parametrize("case", THEIRS, ids=lambda case: case["name"])
def test_both_decide_the_cases_of_the_reference_as_recorded(driver, case):
    assert [decide(case, preset) for preset in PRESETS] == case["reference"]
    assert driver(decide=case) == LISTED.get(case["name"], case["reference"])


@pytest.mark.parametrize("preset", PRESETS)
def test_the_imported_presets_are_those_of_the_package(preset):
    imported = HERE / "presets" / f"{preset}.yaml"
    assert imported.read_bytes() == packaged_preset(preset).read_bytes()
