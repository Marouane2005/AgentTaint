"""What this SDK says to gateways of its own and of other versions."""

from __future__ import annotations

import json
import socket
import threading

import pytest
from conftest import fixture

from agenttaint_sdk import CONTRACT_VERSION, Agent, GatewayError, Interceptor, Refused, Workspace

CORPUS = fixture("compatibility.json")
EXCHANGES = {exchange["name"]: exchange for exchange in CORPUS["exchanges"]}
KINDS = {"account": "opaque"}
CALLS = {
    "decide": lambda guard: guard.decide(
        "mcp_tool", "sql.pay", {"account": "DE99GOOD"}, kinds=KINDS
    ),
    "held": lambda guard: guard.decide("mcp_tool", "sql.pay", {"account": "DE11NEW"}, kinds=KINDS),
    "observe": lambda guard: guard.observe("sql", "a row"),
    "write": lambda files: files.write("note.txt", "hi"),
    "read": lambda files: files.read("note.txt"),
    "shell": lambda files: files.run("cat note.txt").stdout,
    "spawn": lambda agent: agent.spawn(
        "helper", operations=["ipc_send"], resources=["lead"], calls=5
    ).capability,
    "send": lambda agent: agent.send("lead", "done"),
    "receive": lambda agent: agent.receive().text,
    "budget": lambda agent: agent.budget(),
}
RESULTS = {
    "decide": {"account": "DE99GOOD"},
    "observe": "*",
    "write": None,
    "read": "hi",
    "shell": "hi",
    "spawn": "*",
    "send": None,
    "receive": "done",
    "budget": EXCHANGES["budget"]["answer"]["budget"],
}


@pytest.fixture
def play(tmp_path):
    """Does one call against a gateway that gives the recorded answers.

    Returns what was asked and what came of it.
    """
    path = tmp_path / "s"

    def one(name, change=lambda answer: None):
        path.unlink(missing_ok=True)
        # An interceptor says hello first.
        clients = {
            "interceptors": lambda: Interceptor(path),
            "workspace": lambda: Workspace(path),
            "agents": lambda: Agent(path, "*"),
        }
        kind = EXCHANGES[name]["socket"]
        answers = [EXCHANGES["hello"]["answer"]] if kind == "interceptors" else []
        last = json.loads(json.dumps(EXCHANGES[name]["answer"]))
        change(last)
        asked = []
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(path))
            listener.listen()

            def serve():
                for answer in [*answers, last]:
                    connection, _ = listener.accept()
                    with connection, connection.makefile("rb") as lines:
                        asked.append(json.loads(lines.readline()))
                        connection.sendall(json.dumps(answer).encode())

            server = threading.Thread(target=serve, daemon=True)
            server.start()
            try:
                return asked, CALLS[name](clients[kind]())
            finally:
                server.join(5)

    return one


def test_the_corpus_is_for_this_version():
    assert CORPUS["contract_version"] == CONTRACT_VERSION
    assert EXCHANGES.keys() == CALLS.keys() | {"hello"}


@pytest.mark.parametrize("name", RESULTS)
def test_requests_and_answers_are_as_recorded(play, name):
    asked, result = play(name)
    assert asked[-1] == EXCHANGES[name]["send"]
    if asked[:-1]:
        assert asked[0] == EXCHANGES["hello"]["send"]
    assert result == RESULTS[name]


def test_a_refusal_is_as_recorded(play):
    with pytest.raises(Refused) as caught:
        play("held")
    assert caught.value.is_held and caught.value.decision_id == "*"


@pytest.mark.parametrize("name", RESULTS)
def test_older_and_newer_gateways_of_this_major_version_work(play, name):
    # Gateways before 1.8 do not say their version.
    assert play(name, lambda answer: answer.pop("contract_version"))[1] == RESULTS[name]
    for version in CORPUS["accepted_versions"]:
        said = play(name, lambda answer, v=version: answer.update(contract_version=v))
        assert said[1] == RESULTS[name]


@pytest.mark.parametrize("name", CALLS)
@pytest.mark.parametrize("version", [*CORPUS["refused_versions"], None, 2])
def test_gateways_of_another_major_version_are_refused(play, name, version):
    why = CORPUS["refused_versions"].get(version, "malformed contract version")
    with pytest.raises(GatewayError, match=why):
        play(name, lambda answer: answer.update(contract_version=version))
