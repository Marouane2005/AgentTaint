"""Runs the cases of vectors.json through the Python REWIND.

    PYTHONPATH=REWIND/src python reference.py          # writes what it answers
    PYTHONPATH=REWIND/src python reference.py --check  # fails on a difference
"""

import copy
import json
import sqlite3
import sys
import tempfile
from pathlib import Path

from rewind.compensation.classify import classify_response
from rewind.compensation.hashing import canonical_sha256
from rewind.compensation.source import parse_source
from rewind.contracts.business_key import derive_business_key
from rewind.contracts.jsonlogic import evaluate
from rewind.contracts.jsonpath import read_path
from rewind.contracts.loader import (
    load_contract_text,
    parse_rewind_metadata,
    require_known_tool,
    validate_tool_arguments,
)
from rewind.errors import RewindError
from rewind.journal.store import Journal

VECTORS = Path(__file__).with_name("vectors.json")
REFUSED = "refused"
CALL_EVENTS = {
    "forwarded": ("FORWARDED", "FORWARDED", ("INTENT_RECORDED",)),
    "cancel": ("CANCEL_REQUESTED", "CANCEL_REQUESTED", ("INTENT_RECORDED", "FORWARDED")),
    "lost": ("IN_DOUBT", "TRANSPORT_LOST", ("INTENT_RECORDED", "FORWARDED", "CANCEL_REQUESTED")),
}


def change(document, changes):
    """Sets or removes what each JSON pointer names."""
    document = copy.deepcopy(document)
    for pointer, *value in changes:
        *parents, last = pointer.split("/")[1:]
        place = document
        for part in parents:
            place = place[int(part)] if isinstance(place, list) else place[part]
        last = int(last) if isinstance(place, list) else last
        if value:
            place[last] = value[0]
        else:
            del place[last]
    return document


def intent(contract, step):
    tool = require_known_tool(contract, step["tool"])
    metadata = parse_rewind_metadata(step.get("metadata"))
    validate_tool_arguments(tool, step["arguments"])
    key = derive_business_key(
        contract=contract,
        tool=tool,
        arguments=step["arguments"],
        jsonrpc_id=step.get("jsonrpc_id", 1),
        client_key=metadata.business_op_key,
    )
    return key, canonical_sha256(step["arguments"]), metadata.parent_call_id


class Scenario:
    """The steps of a scenario, on a journal of the reference."""

    def __init__(self, contract, folder):
        self.contract, self.path = contract, Path(folder) / "journal.sqlite"
        self.journal = Journal.open(self.path)
        self.journal.record_proxy_session(session_id="s", tx_id="s")
        self.names, self.runs = {}, {}

    def run(self, step):
        do, name = step["do"], step.get("id")
        if do == "restart":
            self.journal.close()
            self.journal = Journal.open(self.path)
            return self.journal.classify_orphans() + self.journal.compensations_classified
        if hasattr(self, do):
            getattr(self, do)(name, step)
        else:
            state, event, only_from = CALL_EVENTS[do]
            self.mark(name, state, event, only_from)
        return self.state(name)

    def state(self, name):
        if name not in self.names:
            row = self.journal.connection.execute("SELECT state FROM tool_calls WHERE call_id = ?", (name,))
            return row.fetchone()[0]
        for row in self.journal.compensation_report()["compensations"]:
            if row["compensation_id"] == self.names[name]:
                return [row["effective_status"], row["reversed_minor"]]
        raise AssertionError(name)

    def mark(self, name, state, event, only_from, payload=None):
        self.journal.mark_tool_state(
            call_id=name, tx_id="s", state=state, event_type=event, only_from=only_from, payload_sha256=payload,
            evidence_kind="RESPONSE_CONFIRMED" if payload else None,
        )  # fmt: skip

    def intent(self, name, step):
        key, arguments, parent = intent(self.contract, step)
        self.journal.record_tool_intent(
            call_id=name, tx_id="s", jsonrpc_id=json.dumps(step.get("jsonrpc_id", 1)), tool_name=step["tool"],
            business_key=key.scope, business_key_trust=key.trust, arguments_sha256=arguments, parent_call_id=parent,
        )  # fmt: skip

    def observed(self, name, step):
        self.mark(name, "RESPONSE_OBSERVED", "RESPONSE_OBSERVED", ("FORWARDED",), canonical_sha256(step["result"]))

    def resolve(self, name, step):
        self.journal.resolve_in_doubt(call_id=name, tx_id="s", **step["resolution"])

    def plan(self, name, step):
        planned = self.journal.plan_compensation(
            self.contract, call_id=step["call"], tx_id="s", source=parse_source(json.dumps(step["source"]).encode()),
            attest_output=step.get("attest", False),
        )  # fmt: skip
        self.names[name] = planned.compensation_id
        assert planned.request_sha256 == step.setdefault("request_sha256", planned.request_sha256)

    def dispatch(self, name, step):
        source = parse_source(json.dumps(step["source"]).encode())
        contract = load_contract_text(json.dumps(change(BASE, step.get("change", []))))
        prepared = self.journal.prepare_compensation_run(
            contract, self.names[name], source, attest_output=step.get("attest", False)
        )
        self.journal.record_compensation_intent(self.names[name], prepared.request.request_sha256)
        self.runs[name] = prepared

    def dispatched(self, name, _step):
        self.journal.record_compensation_forwarded(self.names[name])

    def answered(self, name, step):
        run = self.runs[name]
        outcome = classify_response(
            run.block, step["response"], input_value=run.input_value,
            target_amount_minor=run.request.target_amount_minor,
        )  # fmt: skip
        self.journal.record_compensation_outcome(self.names[name], outcome, canonical_sha256(step["response"]))

    def dropped(self, name, _step):
        self.journal.record_compensation_transport_lost(self.names[name])

    def settle(self, name, step):
        self.journal.resolve_compensation(
            self.names[name], partial_rule_declared=self.journal.compensation_partial_rule_declared(
                self.contract, self.names[name]
            ), **step["resolution"],
        )  # fmt: skip

    def supplement(self, name, step):
        self.journal.supplement_compensation(self.names[name], **step["supplement"])

    def totals(self):
        calls = self.journal.reconciliation_summary()
        rows = self.journal.compensation_report()
        kept = ("in_doubt_total", "unresolved", "resolved", "resolved_by_decision", "superseded_resolutions")
        by_status = {name: count for name, count in rows["by_status"].items() if count}
        return {
            "calls": {key: calls[key] for key in kept},
            "by_status": by_status,
            "monetary_totals": rows["monetary_totals"],
        }


def answer(run):
    # A missing row of a scenario, and a row that the schema refuses, are refusals too.
    try:
        return run()
    except (RewindError, sqlite3.IntegrityError, KeyError):
        return REFUSED


def run_scenario(case):
    with tempfile.TemporaryDirectory() as folder:
        scenario = Scenario(load_contract_text(json.dumps(BASE)), folder)
        for step in case["steps"]:
            step["expected"] = answer(lambda step=step: scenario.run(step))
        totals = scenario.totals()
        scenario.journal.close()
        return totals


def run(case):
    match case["kind"]:
        case "contract":
            return bool(load_contract_text(json.dumps(change(BASE, case["change"]))))
        case "contract_text":
            return bool(load_contract_text(case["text"]))
        case "logic":
            return {"value": evaluate(case["rule"], vectors["data"])}
        case "path":
            found, value = read_path(vectors["document"], case["path"])
            return {"found": found, "value": value}
        case "hash":
            return canonical_sha256(case["value"])
        case "call":
            contract = load_contract_text(json.dumps(change(BASE, case.get("change", []))))
            key, arguments, _parent = intent(contract, case)
            return {"business_key": key.scope, "trust": key.trust, "arguments_sha256": arguments}
        case "source":
            return bool(parse_source(case["text"].encode()))
        case "scenario":
            return run_scenario(case)
    raise ValueError(case["kind"])


vectors = json.loads(VECTORS.read_text())
BASE = vectors["contract"]
if __name__ == "__main__":
    for case in vectors["cases"]:
        case["expected"] = answer(lambda case=case: run(case))
    lines = ",\n".join("    " + json.dumps(case, ensure_ascii=False) for case in vectors["cases"])
    text = json.dumps(vectors | {"cases": 0}, indent=2, ensure_ascii=False)
    text = text.removesuffix("0\n}") + f"[\n{lines}\n  ]\n}}\n"
    if sys.argv[1:] == ["--check"]:
        sys.exit(None if VECTORS.read_text() == text else "vectors.json differs from the reference")
    VECTORS.write_text(text)
    print(f"{len(vectors['cases'])} cases")
