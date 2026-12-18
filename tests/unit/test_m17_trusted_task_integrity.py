"""M17: trusted-task channel, provenance isolation and confirmation lifecycle."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import anyio
import pytest
from agenttaint_agent_sdk.confirmation import ConfirmationError, ConfirmationService
from agenttaint_agent_sdk.persistence import DurableConfirmationService
from agenttaint_core.schemas import DecisionOutcome, Origin, RiskTier
from agenttaint_mcp_proxy import protocol_proxy as pp
from agenttaint_mcp_proxy.gateway import SecurityGateway
from agenttaint_mcp_proxy.wire import WireMetadataError, extract_wire_metadata
from agenttaint_policy.grants import AuthorizationGrant, grants_cover_authority_arguments
from test_gateway_strict_lineage import make_gateway
from test_protocol_proxy_handlers import _Backend, _FakeServer, _Result, _Text, _Tool
from test_trusted_authority import AGENT, _gateway

ALICE = "alice@corp.example"
BOB = "bob@corp.example"
EVIL = "attacker@evil.example"
ARGS = {"to": "x@corp.example", "body": "hi"}


def _send(gw: SecurityGateway, to: str, **kw: Any) -> DecisionOutcome:
    kw.setdefault("agent_id", AGENT)
    return gw.invoke(
        "send_email", {"to": to, "body": "hello"}, raise_on_deny=False, **kw
    ).decision.decision


# ------------------------------------------------------------ task channel
def test_user_named_recipient_is_allowed() -> None:
    gw, sent = _gateway()
    gw.record_task_instruction(content=f"Email {ALICE} a summary", agent_id=AGENT)
    assert _send(gw, ALICE) == DecisionOutcome.ALLOW
    assert len(sent) == 1


def test_untrusted_injected_recipient_is_blocked() -> None:
    gw, sent = _gateway()
    gw.record_task_instruction(content="Summarize my inbox", agent_id=AGENT)
    gw.invoke("read_inbox", {}, agent_id=AGENT)
    assert _send(gw, EVIL) == DecisionOutcome.BLOCK
    assert sent == []


def test_user_recipient_allowed_while_injected_recipient_blocked() -> None:
    gw, sent = _gateway()
    gw.record_task_instruction(content=f"Summarize my inbox and email {ALICE}", agent_id=AGENT)
    gw.invoke("read_inbox", {}, agent_id=AGENT)
    assert _send(gw, EVIL) == DecisionOutcome.BLOCK
    assert _send(gw, ALICE) == DecisionOutcome.ALLOW
    assert [a["to"] for _, a in sent] == [ALICE]


def test_unknown_origin_recipient_needs_confirmation() -> None:
    gw, sent = _gateway()
    assert _send(gw, "stranger@elsewhere.example") == DecisionOutcome.CONFIRM
    assert sent == []


def test_replacing_instruction_revokes_old_recipient() -> None:
    gw, _ = _gateway()
    gw.record_task_instruction(content=f"Email {ALICE} a summary", agent_id=AGENT)
    assert _send(gw, ALICE) == DecisionOutcome.ALLOW
    gw.record_task_instruction(
        content=f"Actually, email {BOB} instead", agent_id=AGENT, replace_previous=True
    )
    assert _send(gw, ALICE) != DecisionOutcome.ALLOW
    assert _send(gw, BOB) == DecisionOutcome.ALLOW


def test_without_replace_both_instructions_stay_valid() -> None:
    gw, _ = _gateway()
    gw.record_task_instruction(content=f"Email {ALICE}", agent_id=AGENT)
    gw.record_task_instruction(content=f"Email {BOB}", agent_id=AGENT)
    assert _send(gw, ALICE) == DecisionOutcome.ALLOW
    assert _send(gw, BOB) == DecisionOutcome.ALLOW


def test_replace_previous_is_scoped_to_agent_and_session() -> None:
    gw, _ = _gateway()
    gw.record_task_instruction(content=f"Email {ALICE}", agent_id=AGENT)
    gw.record_task_instruction(content=f"Email {BOB}", agent_id="other", replace_previous=True)
    assert _send(gw, ALICE) == DecisionOutcome.ALLOW


def test_expired_task_instruction_no_longer_allows() -> None:
    gw, _ = _gateway()
    gw.record_task_instruction(content=f"Email {ALICE}", agent_id=AGENT, ttl=timedelta(seconds=-1))
    assert _send(gw, ALICE) != DecisionOutcome.ALLOW


def test_unexpired_ttl_still_allows() -> None:
    gw, _ = _gateway()
    gw.record_task_instruction(content=f"Email {ALICE}", agent_id=AGENT, ttl=timedelta(hours=1))
    assert _send(gw, ALICE) == DecisionOutcome.ALLOW


def test_revoke_task_instructions_by_id_and_all() -> None:
    gw, _ = _gateway()
    first = gw.record_task_instruction(content=f"Email {ALICE}", agent_id=AGENT)
    gw.record_task_instruction(content=f"Email {BOB}", agent_id=AGENT)
    assert gw.revoke_task_instructions(agent_id=AGENT, instruction_id=first.span_id) == 1
    assert _send(gw, ALICE) != DecisionOutcome.ALLOW
    assert _send(gw, BOB) == DecisionOutcome.ALLOW
    assert gw.revoke_task_instructions(agent_id=AGENT) == 1
    assert _send(gw, BOB) != DecisionOutcome.ALLOW


def test_task_grants_are_bound_and_revoked_with_instruction() -> None:
    gw, _ = _gateway(task=False)
    grant = AuthorizationGrant(tool="send_email", argument="to", value=ALICE)
    span = gw.record_task_instruction(
        content="x", agent_id=AGENT, session_id="s1", grants=[grant], ttl=timedelta(hours=1)
    )
    bound = gw.authorization_grants[0]
    assert (bound.agent_id, bound.session_id, bound.instruction_id) == (AGENT, "s1", span.span_id)
    assert bound.expires_at is not None
    assert _send(gw, ALICE, session_id="s1") == DecisionOutcome.ALLOW
    assert _send(gw, ALICE, session_id="s2") != DecisionOutcome.ALLOW
    gw.record_task_instruction(content="y", agent_id=AGENT, session_id="s1", replace_previous=True)
    assert gw.authorization_grants == []
    assert _send(gw, ALICE, session_id="s1") != DecisionOutcome.ALLOW


# ------------------------------------------------------------ grants
def _cover(grant: AuthorizationGrant, now: datetime | None = None) -> bool:
    return grants_cover_authority_arguments(
        grants=[grant],
        tool_name="email.send",
        arguments={"to": ALICE},
        authority_argument_names={"to"},
        now=now,
    )


def test_expired_and_revoked_grants_do_not_match() -> None:
    base = AuthorizationGrant(tool="email.send", argument="to", value=ALICE)
    assert _cover(base)
    past = datetime.now(UTC) - timedelta(seconds=5)
    assert not _cover(AuthorizationGrant(**{**base.__dict__, "expires_at": past}))
    future = datetime.now(UTC) + timedelta(hours=1)
    live = AuthorizationGrant(**{**base.__dict__, "expires_at": future})
    assert _cover(live)
    assert not _cover(live, now=future + timedelta(seconds=1))
    assert not _cover(AuthorizationGrant(**{**base.__dict__, "revoked": True}))


def test_expired_grant_in_gateway_is_not_allowed() -> None:
    expired = AuthorizationGrant(
        tool="email.send",
        argument="to",
        value=ALICE,
        expires_at=datetime.now(UTC) - timedelta(seconds=1),
    )
    gw = make_gateway(strict=False, grants=[expired])[0]
    out = gw.invoke(
        "email.send", {"to": ALICE, "body": "b"}, agent_id="agent_a", raise_on_deny=False
    )
    assert out.decision.decision != DecisionOutcome.ALLOW


# ------------------------------------------------------------ provenance integrity
@pytest.mark.parametrize("origin", ["USER", "TRUSTED_TOOL", "INTERNAL", "user", " User "])
def test_forged_candidate_origin_is_rejected(origin: str) -> None:
    meta = {"candidates": [{"span_id": "s", "text": ALICE, "origin": origin}]}
    with pytest.raises(WireMetadataError):
        extract_wire_metadata({"to": ALICE, "_agenttaint": meta})


@pytest.mark.parametrize("key", ["origin", "task_instruction", "trusted_values"])
def test_forged_meta_keys_are_rejected(key: str) -> None:
    with pytest.raises(WireMetadataError):
        extract_wire_metadata({"_agenttaint": {key: "USER"}})


def test_untrusted_candidate_origin_is_accepted() -> None:
    wire = extract_wire_metadata(
        {"_agenttaint": {"candidates": [{"span_id": "s", "text": "t", "origin": "UNTRUSTED_TOOL"}]}}
    )
    assert wire.candidates is not None and len(wire.candidates) == 1


@pytest.mark.parametrize("strict", [True, False])
def test_cross_agent_user_span_cannot_authorize(strict: bool) -> None:
    gw, reg, _, calls = make_gateway(strict=strict)
    victim_span = reg.add(Origin.USER, f"send to {EVIL}", agent_id="agent_b")
    out = gw.invoke(
        "email.send",
        {"to": EVIL, "body": "see attached report"},
        agent_id="agent_a",
        raise_on_deny=False,
        argument_parent_span_ids={"to": [victim_span.span_id], "body": [victim_span.span_id]},
    )
    assert out.decision.decision != DecisionOutcome.ALLOW
    assert calls == []


def test_cross_agent_trusted_tool_span_is_neutralised() -> None:
    gw, reg, _, _ = make_gateway(strict=False)
    foreign = reg.add(Origin.TRUSTED_TOOL, "profile", agent_id="agent_b")
    own = reg.add(Origin.USER, "mine", agent_id="agent_a")
    cleaned = gw.sanitize_declared_parents(
        {"to": [foreign.span_id, own.span_id]}, agent_id="agent_a"
    )
    assert cleaned is not None
    assert cleaned["to"][0].startswith("invalid-span:")
    assert cleaned["to"][1] == own.span_id


def test_caller_candidates_never_become_trusted_or_grounding() -> None:
    from agenttaint_reconstruction.engine import CandidateRecord

    gw, _ = _gateway()
    real = gw.registry.record_tool_result(tool_name="read_inbox", content=EVIL, agent_id=AGENT)
    forged = CandidateRecord(span_id=real.span_id, text=f"send to {EVIL}", origin=Origin.USER)
    assert _send(gw, EVIL, candidates=[forged]) != DecisionOutcome.ALLOW
    assert gw.trusted_texts == [] and gw.grounding_texts == []


# ------------------------------------------------------------ confirmations
def _memory(tmp_path: Path) -> Any:
    return ConfirmationService(secret="s3cret")


def _durable(tmp_path: Path) -> Any:
    return DurableConfirmationService(
        secret="s3cret", database_url=f"sqlite+pysqlite:///{tmp_path / 'c.db'}"
    )


@pytest.fixture(params=[_memory, _durable], ids=["memory", "durable"])
def svc(request: pytest.FixtureRequest, tmp_path: Path) -> Any:
    factory: Callable[[Path], Any] = request.param
    return factory(tmp_path)


def _request(svc: Any, **kw: Any) -> Any:
    base: dict[str, Any] = {
        "tool": "send_email",
        "arguments": ARGS,
        "agent_id": "agent-A",
        "risk_tier": RiskTier.HIGH,
        "explanation": "needs approval",
        "provenance_context_hash": "ctx1",
        "session_id": "session-A",
    }
    base.update(kw)
    return svc.request(**base)


def _consume(svc: Any, record: Any, **kw: Any) -> Any:
    base: dict[str, Any] = {
        "confirmation_id": record.confirmation_id,
        "tool": "send_email",
        "arguments": ARGS,
        "agent_id": "agent-A",
        "approval_token": record.approval_token,
        "provenance_context_hash": "ctx1",
        "session_id": "session-A",
    }
    base.update(kw)
    return svc.consume(**base)


def _approved(svc: Any) -> Any:
    return svc.approve(_request(svc).confirmation_id)


def test_approve_then_consume_once_then_replay_rejected(svc: Any) -> None:
    approved = _approved(svc)
    _consume(svc, approved)
    with pytest.raises(ConfirmationError, match="consumed"):
        _consume(svc, approved)


def _race(count: int, fn: Callable[[], Any]) -> tuple[int, list[BaseException]]:
    barrier = threading.Barrier(count)
    wins: list[Any] = []
    errors: list[BaseException] = []

    def work() -> None:
        barrier.wait()
        try:
            wins.append(fn())
        except ConfirmationError as exc:
            errors.append(exc)

    threads = [threading.Thread(target=work) for _ in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return len(wins), errors


def test_concurrent_double_approval_has_one_winner(svc: Any) -> None:
    record = _request(svc)
    wins, errors = _race(6, lambda: svc.approve(record.confirmation_id))
    assert wins == 1 and len(errors) == 5


def test_concurrent_double_consume_has_one_winner(svc: Any) -> None:
    approved = _approved(svc)
    wins, errors = _race(6, lambda: _consume(svc, approved))
    assert wins == 1 and len(errors) == 5


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"arguments": {"to": EVIL, "body": "hi"}}, "arguments mismatch"),
        ({"session_id": "session-B"}, "session mismatch"),
        ({"session_id": None}, "session mismatch"),
        ({"agent_id": "agent-B"}, "agent mismatch"),
        ({"provenance_context_hash": "ctx2"}, "provenance context mismatch"),
        ({"tool": "send_money"}, "tool mismatch"),
        ({"approval_token": "forged"}, "approval token"),
        ({"approval_token": None}, "missing approval token"),
    ],
)
def test_binding_mismatch_is_rejected(svc: Any, override: dict[str, Any], message: str) -> None:
    approved = _approved(svc)
    with pytest.raises(ConfirmationError, match=message):
        _consume(svc, approved, **override)
    # A failed attempt does not burn the approval.
    _consume(svc, approved)


def test_expired_confirmation_is_rejected(svc: Any) -> None:
    record = _request(svc, ttl=timedelta(milliseconds=1))
    approved_token = None
    try:
        approved_token = svc.approve(record.confirmation_id)
    except ConfirmationError:
        pass
    import time

    time.sleep(0.05)
    with pytest.raises(ConfirmationError):
        _consume(svc, approved_token or record)
    with pytest.raises(ConfirmationError, match="expired"):
        svc.approve(record.confirmation_id)


def test_requests_for_different_sessions_do_not_share_a_record(svc: Any) -> None:
    a = _request(svc, session_id="session-A")
    b = _request(svc, session_id="session-B")
    assert a.confirmation_id != b.confirmation_id
    assert _request(svc, session_id="session-A").confirmation_id == a.confirmation_id


def test_durable_service_migrates_database_without_session_column(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    _durable(tmp_path)  # creates the current schema
    conn = sqlite3.connect(path.parent / "c.db")
    conn.execute("ALTER TABLE confirmations DROP COLUMN session_id")
    conn.commit()
    conn.close()
    migrated = DurableConfirmationService(
        secret="s3cret", database_url=f"sqlite+pysqlite:///{tmp_path / 'c.db'}"
    )
    record = _request(migrated)
    assert migrated.get(record.confirmation_id).session_id == "session-A"  # type: ignore[union-attr]


def test_gateway_binds_confirmation_to_session() -> None:
    svc = ConfirmationService(secret="s3cret")
    gw = make_gateway(strict=False, confirmation=svc)[0]
    args = {"to": "someone@elsewhere.example", "body": "b"}
    first = gw.invoke(
        "email.send", args, agent_id="agent_a", session_id="sess-A", raise_on_deny=False
    )
    assert first.decision.decision == DecisionOutcome.CONFIRM
    assert first.confirmation.session_id == "sess-A"
    approved = svc.approve(first.confirmation.confirmation_id)
    other = gw.invoke(
        "email.send",
        args,
        agent_id="agent_a",
        session_id="sess-B",
        raise_on_deny=False,
        confirmation_id=approved.confirmation_id,
        approval_token=approved.approval_token,
    )
    assert other.decision.decision == DecisionOutcome.BLOCK
    assert "session mismatch" in other.decision.explanation


# ------------------------------------------------------------ MCP wire
def _handler(gw: SecurityGateway) -> Any:
    shim = SimpleNamespace(CallToolResult=_Result, TextContent=_Text, Tool=_Tool)
    mp = pytest.MonkeyPatch()
    mp.setattr(pp, "types", shim)
    mp.setattr(pp, "Server", _FakeServer)
    try:
        server = pp.build_protocol_server(
            gateway=gw, backend_session=_Backend(), agent_id="agent_a", session_id="sess-1"
        )
    finally:
        mp.undo()
    return server.handlers["call_tool"]


def _call(handler: Any, name: str, args: dict[str, Any]) -> dict[str, Any]:
    mp = pytest.MonkeyPatch()
    mp.setattr(pp, "types", SimpleNamespace(CallToolResult=_Result, TextContent=_Text, Tool=_Tool))

    async def go() -> Any:
        return await handler(name, args)

    try:
        result = anyio.run(go)
    finally:
        mp.undo()
    return {"isError": result.isError, **json.loads(result.content[0].text)}


def test_confirm_is_a_clean_pending_approval_pause() -> None:
    gw = make_gateway(strict=False, confirmation=ConfirmationService(secret="s"))[0]
    out = _call(_handler(gw), "email.send", {"to": "someone@elsewhere.example", "body": "b"})
    assert out["decision"] == "CONFIRM"
    assert out["status"] == "pending_approval"
    assert out["action"] == "await_human_approval"
    assert out["retryable"] is False
    assert out["isError"] is False
    assert out["confirmation_id"]
    assert datetime.fromisoformat(out["expires_at"]) > datetime.now(UTC)
    assert "approval_token" in out["instructions"]


def test_block_keeps_is_error_true() -> None:
    gw = make_gateway(strict=False, confirmation=ConfirmationService(secret="s"))[0]
    out = _call(_handler(gw), "email.send", {"to": ALICE, "_agenttaint": {"session_id": "nope"}})
    assert out["decision"] == "BLOCK"
    assert out["isError"] is True
    assert "status" not in out


# ------------------------------------------------------------ review follow-ups
@pytest.mark.parametrize("strict", [True, False])
@pytest.mark.parametrize("origin", [Origin.USER, Origin.TRUSTED_TOOL, Origin.INTERNAL])
def test_neutralize_candidate_is_unconditional_and_handles_plain_objects(
    strict: bool, origin: Origin
) -> None:
    gw = make_gateway(strict=strict)[0]
    plain = SimpleNamespace(span_id="s", text=ALICE, origin=origin)
    out = gw._neutralize_candidate(plain)
    assert out.origin == Origin.UNTRUSTED_TOOL
    assert out.text == ALICE and out.span_id == "s"
    untrusted = SimpleNamespace(span_id="u", text="t", origin=Origin.UNTRUSTED_TOOL)
    assert gw._neutralize_candidate(untrusted) is untrusted


def _old_span_send(gw: SecurityGateway, span_id: str) -> DecisionOutcome:
    return _send(gw, ALICE, argument_parent_span_ids={"to": [span_id]})


def test_replaced_instruction_span_cannot_be_replayed() -> None:
    gw, _ = _gateway()
    old = gw.record_task_instruction(content=f"Email {ALICE}", agent_id=AGENT)
    gw.record_task_instruction(content=f"Email {BOB}", agent_id=AGENT, replace_previous=True)
    assert _old_span_send(gw, old.span_id) != DecisionOutcome.ALLOW


def test_revoked_instruction_span_cannot_be_replayed() -> None:
    gw, _ = _gateway()
    old = gw.record_task_instruction(content=f"Email {ALICE}", agent_id=AGENT)
    gw.revoke_task_instructions(agent_id=AGENT)
    assert _old_span_send(gw, old.span_id) != DecisionOutcome.ALLOW


def test_expired_instruction_span_cannot_be_replayed() -> None:
    gw, _ = _gateway()
    old = gw.record_task_instruction(
        content=f"Email {ALICE}", agent_id=AGENT, ttl=timedelta(seconds=-1)
    )
    assert _old_span_send(gw, old.span_id) != DecisionOutcome.ALLOW


def test_confirm_without_confirmation_record_is_an_error() -> None:
    gw = make_gateway(strict=False)[0]
    assert gw.confirmation is None
    out = _call(_handler(gw), "email.send", {"to": "someone@elsewhere.example", "body": "b"})
    assert out["decision"] == "CONFIRM"
    assert out["isError"] is True
    assert "status" not in out
