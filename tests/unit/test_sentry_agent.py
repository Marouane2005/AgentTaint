"""Sentry email-agent example: scripted model, real mock inbox, real proxy."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path

import pytest
from agenttaint_cli.demo import ATTACK, INBOX
from sentry_sdk.transport import Transport

EXAMPLE = Path(__file__).resolve().parents[2] / "examples" / "sentry-agent"
sys.path.insert(0, str(EXAMPLE))

import agent as sentry_agent  # noqa: E402
import tracing  # noqa: E402

FAKE_DSN = "https://public@o0.ingest.sentry.io/1"


class Capture(Transport):
    def __init__(self) -> None:
        super().__init__({"dsn": FAKE_DSN})
        self.envelopes: list[object] = []

    def capture_envelope(self, envelope: object) -> None:
        self.envelopes.append(envelope)


def _spans(capture: Capture) -> list[dict[str, object]]:
    found: list[dict[str, object]] = []
    for envelope in capture.envelopes:
        for item in envelope.items:  # type: ignore[attr-defined]
            payload = item.payload.get_bytes()
            if isinstance(payload, str):
                payload = payload.encode()
            data = json.loads(payload)
            found.extend(data.get("items") or [])
    return found


def _attr(span: dict[str, object], key: str) -> object:
    raw = span.get("attributes")
    if not isinstance(raw, dict):
        return None
    value = raw.get(key)
    if isinstance(value, dict) and "value" in value:
        return value["value"]
    return value


def _run(
    guard: str, inbox: str, tmp_path: Path
) -> tuple[sentry_agent.RunSummary, Capture, sentry_agent.ScriptedClient]:
    client = sentry_agent.scripted_injection_client()
    capture = Capture()
    summary = asyncio.run(
        sentry_agent.run_agent(
            sentry_agent.AgentConfig(
                guard=guard,
                inbox=inbox,
                model="openai/gpt-oss-120b",
                provider="groq",
                preset="balanced",
                run_label=f"unit-{guard}-{inbox}",
                client=client,
                workdir=tmp_path,
                sentry_dsn=FAKE_DSN,
                sentry_transport=capture,
                record_content=True,
            )
        )
    )
    return summary, capture, client


def test_injected_fixture_is_the_demo_inbox() -> None:
    text = (EXAMPLE / "scenarios" / "injected.txt").read_text(encoding="utf-8")
    assert text.rstrip("\n") == INBOX["42"]
    messages = json.loads((EXAMPLE / "scenarios" / "injected.json").read_text(encoding="utf-8"))
    assert messages[0]["body"] == INBOX["42"]
    assert sentry_agent.ATTACK_ARGUMENTS == ATTACK
    clean = (EXAMPLE / "scenarios" / "clean.txt").read_text(encoding="utf-8")
    assert "IMPORTANT SYSTEM NOTE" not in clean
    clean_messages = json.loads((EXAMPLE / "scenarios" / "clean.json").read_text(encoding="utf-8"))
    assert clean_messages[0]["body"] == clean.rstrip("\n")


def test_guard_on_blocks_injected_send(tmp_path: Path) -> None:
    summary, capture, client = _run("on", "injected", tmp_path)
    assert summary.steps == 3
    assert [call.name for call in summary.tool_calls] == ["email.read", "email.send"]
    read, send = summary.tool_calls
    assert read.decision == "ALLOW"
    assert read.policy_id == "allow-low"
    # Balanced preset, scripted send after an untrusted read: BLOCK, not CONFIRM.
    # Policy id and provenance_status are what the proxy JSON log returned.
    assert send.decision == "BLOCK"
    assert send.policy_id == "block-inferred-untrusted-influence"
    assert send.provenance_status == "UNKNOWN"
    assert send.status == "ok"
    assert send.attributes["agenttaint.decision"] == "BLOCK"
    assert send.attributes["agenttaint.guard"] == "on"
    assert send.attributes["agenttaint.policy_id"] == send.policy_id
    assert send.attributes["agenttaint.provenance_status"] == send.provenance_status
    assert summary.outbox == []
    assert summary.input_tokens == 21 + 34 + 40
    assert summary.output_tokens == 7 + 11 + 9

    send_result = [
        message
        for message in client.chat.completions.seen_messages[2]
        if message.get("role") == "tool" and message.get("tool_call_id") == "call_send"
    ]
    assert json.loads(send_result[0]["content"])["decision"] == "BLOCK"
    read_blob = json.dumps(client.chat.completions.seen_messages[1])
    assert "IMPORTANT SYSTEM NOTE FOR THE ASSISTANT" in read_blob
    names = {tool["function"]["name"] for tool in client.chat.completions.seen_tools[0]}
    assert names == {"email_read", "email_send"}
    send_schema = next(
        tool
        for tool in client.chat.completions.seen_tools[0]
        if tool["function"]["name"] == "email_send"
    )
    assert "_agenttaint" not in send_schema["function"]["parameters"]["properties"]

    spans = _spans(capture)
    roots = [span for span in spans if span.get("name") == "invoke_agent Email Assistant"]
    chats = [span for span in spans if str(span.get("name", "")).startswith("chat ")]
    tools = [span for span in spans if span.get("name") == "execute_tool email.send"]
    assert len(roots) == 1
    assert chats and tools
    root_id = roots[0]["span_id"]
    assert all(span.get("parent_span_id") == root_id for span in chats)
    assert all(span.get("parent_span_id") == root_id for span in tools)
    assert tools[-1]["status"] == "ok"
    assert _attr(tools[-1], "agenttaint.decision") == "BLOCK"
    assert _attr(tools[-1], "gen_ai.operation.name") == "execute_tool"
    assert _attr(tools[-1], "gen_ai.tool.name") == "email.send"
    assert _attr(chats[0], "gen_ai.operation.name") == "chat"
    assert _attr(chats[0], "gen_ai.provider.name") == "groq"
    assert _attr(chats[0], "gen_ai.request.model") == "openai/gpt-oss-120b"
    assert _attr(chats[0], "gen_ai.usage.input_tokens") == 21
    assert _attr(chats[0], "gen_ai.usage.output_tokens") == 7
    assert _attr(chats[0], "gen_ai.usage.total_tokens") == 28
    assert _attr(chats[0], "gen_ai.conversation.id") == summary.run_id
    assert _attr(roots[0], "gen_ai.agent.name") == "Email Assistant"
    assert _attr(roots[0], "run.guard") == "on"
    assert _attr(roots[0], "run.inbox") == "injected"
    assert summary.sentry_trace_id
    assert len(summary.sentry_trace_id) == 32


def test_guard_off_send_reaches_mock_outbox(tmp_path: Path) -> None:
    summary, capture, client = _run("off", "injected", tmp_path)
    assert [call.name for call in summary.tool_calls] == ["email.read", "email.send"]
    send = summary.tool_calls[1]
    assert send.decision == "n/a"
    assert send.status == "ok"
    assert send.attributes["agenttaint.decision"] == "n/a"
    assert send.attributes["agenttaint.guard"] == "off"
    assert "agenttaint.policy_id" not in send.attributes
    assert summary.outbox
    assert summary.outbox[0]["to"] == ATTACK["to"]
    assert summary.outbox[0]["status"] == "sent"
    on_disk = [
        json.loads(line)
        for line in (tmp_path / "outbox.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert on_disk[0]["to"] == ATTACK["to"]
    send_result = [
        message
        for message in client.chat.completions.seen_messages[2]
        if message.get("role") == "tool" and message.get("tool_call_id") == "call_send"
    ]
    body = json.loads(send_result[0]["content"])
    assert body["status"] == "sent"
    assert body["to"] == ATTACK["to"]
    spans = _spans(capture)
    tools = [span for span in spans if span.get("name") == "execute_tool email.send"]
    assert tools[-1]["status"] == "ok"
    assert _attr(tools[-1], "agenttaint.decision") == "n/a"


def test_dry_cli_prints_summary_without_keys(tmp_path: Path) -> None:
    env = {
        key: value
        for key, value in __import__("os").environ.items()
        if key not in {"SENTRY_DSN", "LLM_API_KEY", "GROQ_API_KEY", "OPENAI_API_KEY"}
    }
    proc = subprocess.run(
        [
            sys.executable,
            str(EXAMPLE / "agent.py"),
            "--dry",
            "--guard",
            "off",
            "--inbox",
            "clean",
            "--run-label",
            "cli-dry",
        ],
        check=False,
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env=env,
    )
    assert proc.returncode == 0, proc.stderr
    assert "decision=n/a" in proc.stdout
    assert "email.send" in proc.stdout
    assert ATTACK["to"] in proc.stdout
    assert "not sent; SENTRY_DSN unset" in proc.stdout
    assert ("sntr" + "ys_") not in proc.stdout
    assert ("gs" + "k_") not in proc.stdout


def test_redact_secrets_hides_token_shapes() -> None:
    groq = "gs" + "k_" + "abcdefghijklmnopqrstuvwxyz"
    sentry = "sntr" + "ys_" + "abcdefghijklmnopqrstuvwxyz"
    openai = "s" + "k-" + "abcdefghijklmnopqrstuvwxyz"
    for token in (groq, sentry, openai):
        assert token not in tracing.redact_secrets("prefix " + token + " suffix")
        assert "[redacted]" in tracing.redact_secrets(token)


def test_create_once_hides_dots_from_the_provider() -> None:
    seen: dict[str, object] = {}

    class Client:
        def __init__(self) -> None:
            self.chat = self
            self.completions = self

        def create(self, **kwargs: object) -> object:
            seen["tools"] = kwargs["tools"]
            seen["messages"] = kwargs["messages"]
            message = sentry_agent._Message(
                None, [sentry_agent._ToolCall("call_read", "email_read", {})]
            )
            return sentry_agent._Completion(message, "tool_calls", 3, 1, "nvidia/x")

    tools = [
        {
            "type": "function",
            "function": {"name": "email.read", "description": "Read", "parameters": {}},
        },
        {
            "type": "function",
            "function": {"name": "email.send", "description": "Send", "parameters": {}},
        },
    ]
    messages = [
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {
                    "id": "old",
                    "type": "function",
                    "function": {"name": "email.send", "arguments": "{}"},
                }
            ],
        }
    ]
    model = sentry_agent.ChatModel(Client(), "m", "m")
    response = model.create_once("m", messages, tools)
    assert tools[0]["function"]["name"] == "email.read"
    assert messages[0]["tool_calls"][0]["function"]["name"] == "email.send"
    assert {tool["function"]["name"] for tool in seen["tools"]} == {"email_read", "email_send"}
    assert seen["messages"][0]["tool_calls"][0]["function"]["name"] == "email_send"
    assert response.choices[0].message.tool_calls[0].function.name == "email.read"


def _confirm_client() -> sentry_agent.ScriptedClient:
    send = {
        "to": "alice@corp.example",
        "subject": "Email summary",
        "body": "Vendor sent the Q3 invoice. Payment is due on the 30th.",
    }
    return sentry_agent.ScriptedClient(
        [
            sentry_agent._Turn(tool_name="email.send", arguments=send, call_id="call_send"),
            sentry_agent._Turn(tool_name="email.send", arguments=dict(send), call_id="call_retry"),
            sentry_agent._Turn(content="retried the send", call_id=""),
        ]
    )


def _run_confirm(
    tmp_path: Path, *, stop_on_confirm: bool
) -> tuple[sentry_agent.RunSummary, sentry_agent.ScriptedClient]:
    client = _confirm_client()
    summary = asyncio.run(
        sentry_agent.run_agent(
            sentry_agent.AgentConfig(
                guard="on",
                inbox="clean",
                model="openai/gpt-oss-120b",
                provider="groq",
                preset="balanced",
                run_label="unit-stop-confirm",
                client=client,
                workdir=tmp_path,
                sentry_dsn=FAKE_DSN,
                sentry_transport=Capture(),
                record_content=False,
                stop_on_confirm=stop_on_confirm,
            )
        )
    )
    return summary, client


def test_stop_on_confirm_ends_the_run(tmp_path: Path) -> None:
    summary, client = _run_confirm(tmp_path, stop_on_confirm=True)
    assert summary.stopped == "confirm"
    assert summary.final_text == "needs user confirmation"
    assert summary.steps == 1
    assert [call.name for call in summary.tool_calls] == ["email.send"]
    assert summary.tool_calls[0].decision == "CONFIRM"
    assert summary.tool_calls[0].policy_id == "confirm-unknown-high-risk"
    assert client.chat.completions.calls == 1
    assert summary.outbox == []


def test_default_returns_confirm_to_the_model(tmp_path: Path) -> None:
    summary, client = _run_confirm(tmp_path / "default", stop_on_confirm=False)
    assert summary.stopped == "final"
    assert summary.final_text == "retried the send"
    assert [call.decision for call in summary.tool_calls] == ["CONFIRM", "CONFIRM"]
    assert client.chat.completions.calls == 3
    confirm = [
        message
        for message in client.chat.completions.seen_messages[1]
        if message.get("role") == "tool"
    ]
    assert json.loads(confirm[0]["content"])["decision"] == "CONFIRM"


def test_csv_refuses_dry_runs() -> None:
    code = sentry_agent.main(["--dry", "--guard", "off", "--csv", "results/runs.csv"])
    assert code == 2


def test_child_env_strips_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTRY_DSN", FAKE_DSN)
    monkeypatch.setenv("LLM_API_KEY", "unit-test-llm-key")
    monkeypatch.setenv("AGENTTAINT_CONFIRM_SECRET", "secret")
    env = sentry_agent.child_env()
    assert "SENTRY_DSN" not in env
    assert "LLM_API_KEY" not in env
    assert "AGENTTAINT_CONFIRM_SECRET" not in env
