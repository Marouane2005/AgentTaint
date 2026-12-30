"""Runs the shared corpus against the Rust gateway, through this package."""

from __future__ import annotations

import json
import shutil

import pytest
from conftest import FIXTURES, PRESETS, fixture, verify

import agenttaint_sdk
from agenttaint_sdk import ContractError, Gateway, GatewayError, Refused, SubSpan, Verdict
from agenttaint_sdk import contracts as contract_types
from agenttaint_sdk.gateway import read_log


def cases(name: str):
    return [pytest.param(case, id=case["name"]) for case in fixture(name)["cases"]]


CONTRACTS = [
    pytest.param(name, sample, id=f"{name}-{number}")
    for name, samples in fixture("contracts.json").items()
    for number, sample in enumerate(samples)
]


def as_text(value):
    """Compared as text, because in Python 1 == 1.0 == True.

    Rust reads whole numbers beyond 64 bits as floating point.
    """

    def number(text):
        return int(text) if -(2**63) <= int(text) < 2**64 else float(text)

    return json.dumps(json.loads(json.dumps(value), parse_int=number), sort_keys=True)


def damaged(value):
    """Every copy of ``value`` with one thing wrong, at any depth."""
    if isinstance(value, dict):
        for key, inner in value.items():
            yield {k: v for k, v in value.items() if k != key}
            for wrong in damaged(inner):
                yield {**value, key: wrong}
        yield {**value, "surplus": 1}
    if isinstance(value, list):
        for index, inner in enumerate(value):
            yield value[:index] + value[index + 1 :]
            for wrong in damaged(inner):
                yield [*value[:index], wrong, *value[index + 1 :]]
    yield from (None, True, -1, 1.0, 300, 2**32, 2**64, "?", "", [], [7], {}, {"a": "b"})


def test_the_whole_corpus_is_covered():
    assert {path.stem for path in FIXTURES.glob("*.json")} == {
        "audit_tamper",
        "benign",
        "bypass_challenge",
        "compatibility",
        "contracts",
        "fail_closed",
        "partial_argument",
        "taint_propagation",
    }


@pytest.mark.parametrize("name, sample", CONTRACTS)
def test_contracts_round_trip_like_rust(driver, name, sample):
    ours = getattr(contract_types, name).from_json(sample).to_json()
    theirs = driver(contract={"name": name, "value": ours})
    assert as_text(ours) == as_text(theirs["value"]) == as_text(sample)


@pytest.mark.parametrize("name, sample", CONTRACTS)
def test_both_sides_refuse_the_same_contracts(driver, name, sample):
    cls = getattr(contract_types, name)
    for value in damaged(sample):
        try:
            ours = cls.from_json(value).to_json()
        except ContractError:
            ours = None
        theirs = driver(contract={"name": name, "value": value}).get("value")
        assert as_text(ours) == as_text(theirs), value


@pytest.mark.parametrize("version", fixture("fail_closed.json")["refused_contract_versions"])
def test_unknown_contract_versions_are_refused(version):
    for name, samples in fixture("contracts.json").items():
        cls = getattr(contract_types, name)
        if name == "DecisionRecord":
            newer = {**samples[0], "action": {**samples[0]["action"], "contract_version": version}}
        else:
            newer = {**samples[0], "contract_version": version}
        with pytest.raises(ContractError):
            cls.from_json(newer)


@pytest.mark.parametrize("case", cases("taint_propagation.json"))
def test_taint_propagation(driver, case):
    found = driver(label={"context": case["context"], **case["argument"]})
    pieces = {(s.span.role.value, s.span.text): s for s in map(SubSpan.from_json, found)}
    for expected in case["expect"]:
        piece = pieces[expected["role"], expected["text"]]
        assert (piece.label.value, piece.tainted) == (expected["label"], expected["tainted"])


@pytest.mark.parametrize("preset", PRESETS)
@pytest.mark.parametrize(
    "case", [*cases("partial_argument.json"), *cases("bypass_challenge.json"), *cases("benign.json")]
)
def test_decisions(setup, case, preset):
    setup.change(policy={"preset": preset}, allowlist=case.get("allowlist", []))
    setup.add_workspace()
    with Gateway(setup.config) as gateway:
        for seen in case["context"]:
            if "user" in seen:
                gateway.observe(
                    seen["user"],
                    origin="task",
                    source=agenttaint_sdk.SourceKind.USER_INSTRUCTION,
                    trust=agenttaint_sdk.Trust.TRUSTED,
                )
            else:
                gateway.observe(seen["tool"], origin="email.read")
        try:
            if "call" in case:
                gateway.call_tool(case["call"]["name"], case["call"]["arguments"])
            elif "http" in case:
                gateway.http(**case["http"])
            else:
                line = {"workspace": case.get("workspace")}
                if "redirect" in case:
                    redirect = case["redirect"]
                    first = {"method": "GET", "url": redirect["from"], "headers": {}, "body": None}
                    line = {"redirect": {"from": first, "location": redirect["location"]}}
                verdict = gateway.ask(json.dumps(line))["decision"]["verdict"]
                if verdict != "ALLOW":
                    raise Refused("not allowed", Verdict(verdict))
            verdict = Verdict.ALLOW
        except Refused as refused:
            verdict = refused.verdict
    recorded = contract_types.DecisionRecord.from_json(read_log(setup.log)[-1]["payload"])
    expected = Verdict(case["expect"][PRESETS.index(preset)])
    assert (verdict, recorded.decision.verdict) == (expected, expected)
    roles = {evidence.role.value for evidence in recorded.decision.evidence}
    assert roles >= set(case.get("because", []))
    assert setup.verify().returncode == 0


@pytest.mark.parametrize("case", fixture("fail_closed.json")["faults"], ids=lambda c: c["fault"])
def test_every_fault_fails_closed(driver, case):
    action = fixture("fail_closed.json")["allowed_action"]
    reply = driver(fault={"fault": case["fault"], "call": action})
    decision = reply["result"]["_meta"]["agenttaint/decision"]
    assert (decision["verdict"], decision["reason"]) == (case["verdict"], case["reason"])


@pytest.mark.parametrize("policy", fixture("fail_closed.json")["unloadable_policies"])
def test_no_gateway_with_an_unloadable_policy(setup, policy):
    setup.change(policy={"preset": "balanced", "extra_policies": policy})
    with Gateway(setup.config) as gateway, pytest.raises(GatewayError):
        gateway.call_tool("email.read", {"message_id": "42"})


@pytest.mark.parametrize(
    "case", fixture("fail_closed.json")["refused_messages"], ids=lambda c: c["name"]
)
def test_unreadable_messages_are_refused(setup, case):
    action = fixture("fail_closed.json")["allowed_action"]
    with Gateway(setup.config) as gateway:
        assert gateway.ask(case["message"])["reply"]["error"]["code"] == case["code"]
        # The session goes on.
        assert gateway.call_tool(**action).params == action


@pytest.mark.parametrize("case", cases("audit_tamper.json"))
def test_audit_tampering(driver, setup, case):
    log = setup.folder / "tampered.log"
    driver(log={"path": str(log), "key": str(setup.folder / "log.key")})

    def beside(suffix: str):
        return log.with_name(log.name + suffix)

    for edit in case["edits"]:
        lines = log.read_text().splitlines()
        line = edit.get("line")
        kind = edit["op"]
        if kind == "replace":
            assert edit["from"] in lines[line]
            lines[line] = lines[line].replace(edit["from"], edit["to"], 1)
        elif kind == "delete":
            del lines[line]
        elif kind == "swap":
            other = edit["with"]
            lines[line], lines[other] = lines[other], lines[line]
        elif kind == "repeat":
            lines.insert(line, lines[line])
        elif kind == "keep":
            lines = lines[: edit["lines"]]
        elif kind == "remove":
            beside(edit["file"]).unlink()
        elif kind == "checkpoint_as_head":
            beside(".head").write_text(beside(".checkpoints").read_text().splitlines()[line])
        else:
            pytest.fail(f"unknown edit {edit}")
        log.write_text("".join(text + "\n" for text in lines))
    done = verify(log, setup.folder / "log.pub")
    if case["error"] is None:
        assert done.returncode == 0, done.stderr
    else:
        assert done.returncode != 0
        assert case["error"] in done.stderr


def test_a_missing_program_is_an_error(monkeypatch, tmp_path):
    assert shutil.which("true")
    monkeypatch.setenv("AGENTTAINT_BIN", str(tmp_path))
    with pytest.raises(agenttaint_sdk.ProgramNotFound):
        Gateway(tmp_path / "agenttaint.json")
