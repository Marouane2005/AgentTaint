"""Starts the gateway and asks it for decisions."""

from __future__ import annotations

import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .contracts import (
    CONTRACT_VERSION,
    AgentMessage,
    ContractError,
    PolicyDecision,
    SourceKind,
    Trust,
    Verdict,
    check_version,
)
from .programs import GATEWAY, find_program


class GatewayError(RuntimeError):
    """The gateway failed or gave an answer that makes no sense.

    Treat it as a refusal: nothing was allowed.
    """


class Refused(Exception):
    """The gateway did not let something through."""

    def __init__(
        self,
        explanation: str,
        verdict: Verdict = Verdict.BLOCK,
        reason: str = "",
        decision_id: str | None = None,
    ) -> None:
        super().__init__(explanation)
        self.explanation = explanation
        self.verdict = verdict
        self.reason = reason
        self.decision_id = decision_id

    @property
    def is_held(self) -> bool:
        """A person can still approve it; then repeat exactly the same call."""
        return self.verdict is Verdict.CONFIRM


@dataclass(frozen=True)
class Permitted:
    """A request the gateway let through. Send ``params``, not the original."""

    id: int
    method: str
    params: dict[str, Any]


def _session_arguments(
    config: Any, task: str | None, session: str | None, capability: Any
) -> list[str]:
    arguments = ["--config", os.fspath(config)]
    # One argument each: a task may begin with a dash.
    if task is not None:
        arguments.append(f"--task={task}")
    if session is not None:
        arguments.append(f"--session={session}")
    if capability is not None:
        arguments.append(f"--capability={os.fspath(capability)}")
    return arguments


def proxy_command(
    config: Any,
    server: list[str],
    *,
    task: str | None = None,
    session: str | None = None,
    capability: Any = None,
    egress: str | None = None,
) -> list[str]:
    """The command that runs a stdio MCP server behind the gateway.

    Give it to an MCP client in place of ``server``. ``task`` is trusted, so it
    must be what the user typed and never text a model wrote. ``capability`` is
    a file with the agent's capability, issued for ``session``.
    """
    arguments = _session_arguments(config, task, session, capability)
    if egress is not None:
        arguments.append(f"--egress={egress}")
    return [find_program(GATEWAY), "proxy", *arguments, "--", *server]


class Gateway:
    """One session with the gateway, for code that carries out calls itself.

    For every call: ask with :meth:`call_tool`, carry out what it returns, and
    pass the outcome through :meth:`result` before the model sees it. Calls that
    are not allowed raise :class:`Refused`.

    A session cannot be continued by a new process once it has read something,
    so keep the object for as long as the conversation lasts.
    """

    def __init__(
        self,
        config: Any,
        *,
        task: str | None = None,
        session: str | None = None,
        capability: Any = None,
    ) -> None:
        self.session = session or secrets.token_hex(8)
        arguments = _session_arguments(config, task, self.session, capability)
        # A file, because a full pipe nobody reads would block the gateway.
        self._errors = tempfile.TemporaryFile("w+", encoding="utf-8", errors="replace")
        self._process = subprocess.Popen(
            [find_program(GATEWAY), "evaluate", *arguments],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._errors,
            encoding="utf-8",
        )
        self._lock = threading.Lock()
        self._last_id = 0

    def __enter__(self) -> Gateway:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        """Ends the session."""
        with self._lock:
            process = self._process
            if process.stdin and not process.stdin.closed:
                try:
                    process.stdin.close()
                except BrokenPipeError:
                    pass
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            if process.stdout:
                process.stdout.close()
            self._errors.close()

    def ask(self, line: str) -> dict[str, Any]:
        """Sends one line to ``evaluate`` and returns its answer."""
        if "\n" in line or "\r" in line or not line.strip():
            raise ValueError("a message is one non-empty line")
        with self._lock:
            stdin, stdout = self._process.stdin, self._process.stdout
            if stdin is None or stdout is None or stdin.closed:
                raise GatewayError("the session is closed")
            try:
                stdin.write(line + "\n")
                stdin.flush()
                answer = stdout.readline()
            except (OSError, UnicodeError) as error:
                raise GatewayError(f"the gateway stopped: {error}") from error
            except BaseException:
                # Interrupted: the answer would be taken for that to the next question.
                self._process.kill()
                raise
            if not answer.endswith("\n"):
                self._process.wait()
                self._errors.seek(0)
                raise GatewayError(f"the gateway stopped: {self._errors.read().strip()}")
        parsed = json.loads(answer)
        if not isinstance(parsed, dict):
            raise GatewayError(f"unexpected answer: {answer.strip()}")
        return parsed

    def observe(
        self,
        content: str,
        *,
        origin: str,
        source: SourceKind = SourceKind.TOOL_RESULT,
        trust: Trust = Trust.UNTRUSTED,
    ) -> str:
        """Registers something the model is about to read and returns its id.

        If this raises, the model must not get to see the content.
        """
        observed = {"source": source.value, "trust": trust.value, "origin": origin}
        answer = self.ask(json.dumps({"observe": {**observed, "content": content}}))
        span = answer.get("span")
        if not isinstance(span, str):
            raise GatewayError(f"content was not registered: {answer.get('error', answer)}")
        return span

    def request(self, method: str, params: dict[str, Any] | None = None) -> Permitted:
        """Asks whether an MCP request may be sent."""
        with self._lock:
            self._last_id += 1
            number = self._last_id
        message = {"jsonrpc": "2.0", "id": number, "method": method, "params": params or {}}
        answer = self.ask(json.dumps(message))
        forward = answer.get("forward")
        if isinstance(forward, dict) and forward.get("id") == number:
            return Permitted(number, forward["method"], forward.get("params", {}))
        raise _refusal(answer)

    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        capability: list[Any] | None = None,
    ) -> Permitted:
        """Asks whether a tool may be called with these arguments.

        ``capability`` is the chain of another agent that shares the session, as
        ``capability delegate`` printed it. The call is then that agent's.
        """
        params: dict[str, Any] = {"name": name, "arguments": arguments or {}}
        if capability is not None:
            params["_meta"] = {"agenttaint/capability": capability}
        return self.request("tools/call", params)

    def result(self, permitted: Permitted, result: dict[str, Any]) -> dict[str, Any]:
        """Registers the MCP result of a request and returns what to show the model."""
        message = {"jsonrpc": "2.0", "id": permitted.id, "result": result}
        forward = self.ask(json.dumps(message)).get("forward")
        if isinstance(forward, dict) and isinstance(forward.get("result"), dict):
            return dict(forward["result"])
        raise GatewayError("the result is withheld: it could not be recorded")

    def failure(self, permitted: Permitted, message: str) -> None:
        """Registers that a request failed. The message may reach the model too."""
        error = {"code": -32000, "message": message}
        self.ask(json.dumps({"jsonrpc": "2.0", "id": permitted.id, "error": error}))

    def http(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: str | None = None,
    ) -> PolicyDecision:
        """Asks whether an HTTP request may be sent, and returns the decision.

        Do not follow redirects on your own, and check the address the name
        resolves to. The egress proxy does both.
        """
        request = {"method": method, "url": url, "headers": headers or {}, "body": body}
        answer = self.ask(json.dumps({"http": request}))
        if "decision" not in answer:
            raise GatewayError(f"the request was not understood: {answer.get('error', answer)}")
        decision = PolicyDecision.from_json(answer["decision"])
        if decision.verdict is not Verdict.ALLOW:
            text = f"{method} {url}: {decision.verdict.value} ({decision.reason_code})"
            raise Refused(text, decision.verdict, decision.reason_code, decision.decision_id)
        return decision


def _refusal(answer: dict[str, Any]) -> Exception:
    reply = answer.get("reply")
    if not isinstance(reply, dict):
        return GatewayError(f"unexpected answer: {answer}")
    error = reply.get("error")
    result = reply.get("result")
    if isinstance(error, dict):
        text, meta = str(error.get("message")), error.get("data")
    elif isinstance(result, dict):
        parts = [c.get("text", "") for c in result.get("content", []) if isinstance(c, dict)]
        text, meta = "\n".join(parts), result.get("_meta")
    else:
        return GatewayError(f"unexpected answer: {answer}")
    decision = meta.get("agenttaint/decision") if isinstance(meta, dict) else None
    if not isinstance(decision, dict):
        return Refused(text)
    return Refused(text, Verdict(decision["verdict"]), decision["reason"], decision["id"])


class Listener:
    """A gateway process that listens on this machine. Stops with ``close``."""

    def __init__(self, arguments: list[str], ready: str = r"http://\S+") -> None:
        self._process = subprocess.Popen(
            [find_program(GATEWAY), *arguments],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
        )
        assert self._process.stderr is not None
        line = self._process.stderr.readline()
        found = re.search(ready, line)
        if found is None:
            self._process.kill()
            rest = self._process.stderr.read()
            self._process.wait()
            self._process.stderr.close()
            raise GatewayError(f"the gateway did not start: {(line + rest).strip()}")
        #: Where it listens.
        self.url = found.group()
        self._relay = threading.Thread(target=self._pass_on_errors, daemon=True)
        self._relay.start()

    def _pass_on_errors(self) -> None:
        assert self._process.stderr is not None
        for line in self._process.stderr:
            sys.stderr.write(line)

    def __enter__(self) -> Listener:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self._process.terminate()
        self._process.wait()
        self._relay.join()
        if self._process.stderr:
            self._process.stderr.close()

    def proxy_environment(self) -> dict[str, str]:
        """Variables that point common HTTP clients at an egress proxy."""
        names = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")
        # An inherited exception list would let traffic go around the proxy.
        return {**dict.fromkeys(names, self.url), "NO_PROXY": "", "no_proxy": ""}


def egress_proxy(
    config: Any,
    *,
    task: str | None = None,
    session: str | None = None,
    capability: Any = None,
    listen: str = "127.0.0.1:0",
) -> Listener:
    """Starts the forward proxy for an agent's own HTTP and HTTPS traffic."""
    return Listener(
        ["egress", *_session_arguments(config, task, session, capability), f"--listen={listen}"]
    )


def mcp_http(
    config: Any,
    upstream: str,
    *,
    task: str | None = None,
    session: str | None = None,
    capability: Any = None,
    listen: str = "127.0.0.1:0",
) -> Listener:
    """Puts the gateway in front of an MCP server that speaks Streamable HTTP."""
    arguments = [*_session_arguments(config, task, session, capability), f"--listen={listen}"]
    return Listener(["serve-mcp", *arguments, f"--upstream={upstream}"])


def workspace(
    config: Any,
    socket_path: Any,
    *,
    task: str | None = None,
    session: str | None = None,
    capability: Any = None,
) -> Listener:
    """Runs commands and opens files for an agent that has the socket.

    The agent uses it with :class:`Workspace` or with ``agenttaint-sh``.
    """
    path = os.fspath(socket_path)
    arguments = [*_session_arguments(config, task, session, capability), f"--listen={path}"]
    return Listener(["workspace", *arguments], re.escape(path))


def agents(
    config: Any, socket_path: Any, *, task: str | None = None, session: str | None = None
) -> Listener:
    """Serves several agents that share a session, each as an :class:`Agent`."""
    path = os.fspath(socket_path)
    arguments = [*_session_arguments(config, task, session, None), f"--listen={path}"]
    return Listener(["agents", *arguments], re.escape(path))


def interceptors(
    config: Any,
    socket_path: Any,
    *,
    task: str | None = None,
    session: str | None = None,
    capability: Any = None,
) -> Listener:
    """Decides for programs that ask with an :class:`Interceptor`."""
    path = os.fspath(socket_path)
    arguments = [*_session_arguments(config, task, session, capability), f"--listen={path}"]
    return Listener(["interceptors", *arguments], re.escape(path))


def _ask(path: str, request: dict[str, Any], expected: str) -> dict[str, Any]:
    with socket.socket(socket.AF_UNIX) as connection:
        try:
            connection.connect(path)
            connection.sendall(json.dumps(request).encode() + b"\n")
            with connection.makefile("rb") as stream:
                answer = json.loads(stream.read())
        except (OSError, ValueError) as error:
            raise GatewayError(f"the gateway does not answer: {error}") from error
    # Gateways before 1.8 do not say which version they speak.
    if "contract_version" in answer:
        try:
            check_version(answer["contract_version"])
        except ContractError as error:
            raise GatewayError(f"the gateway answers in another version: {error}") from error
    if expected in answer:
        return dict(answer)
    if refused := answer.get("refused"):
        verdict = Verdict(refused["verdict"])
        raise Refused(refused["explanation"], verdict, refused["reason"], refused["id"])
    raise GatewayError(str(answer.get("error", answer)))


class Interceptor:
    """Asks the gateway on behalf of something else that agents act on.

    Put it in front of a database, a mail server or the like: carry out what
    :meth:`decide` returns, and hand out only what went through :meth:`observe`.
    Like the other clients it raises :class:`Refused` and :class:`GatewayError`;
    after either, let nothing pass.
    """

    def __init__(self, socket_path: Any, *, reporter_secret: str | None = None) -> None:
        self._path = os.fspath(socket_path)
        self._secret = reporter_secret
        #: The session that everything counts for.
        self.session = str(self._ask({"hello": {}}, "hello")["hello"]["session"])

    def decide(
        self,
        operation: str,
        target: str,
        arguments: dict[str, Any],
        *,
        kinds: dict[str, str] | None = None,
        capability: list[Any] | None = None,
    ) -> dict[str, Any]:
        """The arguments to use, if the action is allowed.

        ``target`` is what is used, like ``sql.query``. ``kinds`` marks arguments
        that are more sensitive than they look, for example as ``opaque``.
        """
        action = {
            "operation": operation,
            "target": target,
            "arguments": arguments,
            "kinds": kinds or {},
        }
        request: dict[str, Any] = {"decide": action}
        if capability is not None:
            request["capability"] = capability
        return dict(self._ask(request, "allowed")["allowed"]["arguments"])

    def observe(self, origin: str, content: str) -> str:
        """Registers what the agent is about to read, as untrusted. Returns its id."""
        return str(self._ask({"observe": {"origin": origin, "content": content}}, "span")["span"])

    def reserve(
        self,
        model: str,
        input_tokens: int,
        *,
        max_output_tokens: int | None = None,
        capability: list[Any] | None = None,
    ) -> dict[str, Any]:
        """Sets aside what a request to a model may use, before it is sent.

        Returns the ``id`` for :meth:`report`, ``tokens`` and ``cost_micros``.
        Needs the ``reporter_secret``, and the model in the operator's price table.
        """
        asked = {"model": model, "input_tokens": input_tokens}
        if max_output_tokens is not None:
            asked["max_output_tokens"] = max_output_tokens
        request: dict[str, Any] = {"reserve": asked, "reporter_secret": self._secret}
        if capability is not None:
            request["capability"] = capability
        return dict(self._ask(request, "reserved")["reserved"])

    def report(
        self, reservation: str, model: str, *, input_tokens: int, output_tokens: int
    ) -> dict[str, Any]:
        """Replaces what was reserved by what the request came to.

        Without a report, all that was reserved stays counted. Returns the
        ``tokens`` and ``cost_micros`` that are counted now.
        """
        used = {
            "id": reservation,
            "model": model,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
        }
        request = {"usage": used, "reporter_secret": self._secret}
        return dict(self._ask(request, "counted")["counted"])

    def _ask(self, request: dict[str, Any], expected: str) -> dict[str, Any]:
        return _ask(self._path, {"contract_version": CONTRACT_VERSION, **request}, expected)


class Workspace:
    """Commands and files in the workspace of a gateway, from the agent's side.

    Everything raises :class:`Refused` if the gateway does not allow it, and
    :class:`GatewayError` if it cannot be done.
    """

    def __init__(self, socket_path: Any) -> None:
        self._path = os.fspath(socket_path)

    def run(self, command: str, *, working_dir: str = "") -> subprocess.CompletedProcess[str]:
        """Runs a shell command in the sandbox."""
        answer = self._ask({"shell": {"command": command, "working_dir": working_dir}}, "exit")
        return subprocess.CompletedProcess(
            command, answer["exit"], answer["stdout"], answer["stderr"]
        )

    def read(self, path: str) -> str:
        """The text of a file."""
        return str(self._ask({"read": {"path": path}}, "content")["content"])

    def write(self, path: str, content: str) -> None:
        """Creates or replaces a file."""
        self._ask({"write": {"path": path, "content": content}}, "written")

    def _ask(self, request: dict[str, Any], expected: str) -> dict[str, Any]:
        return _ask(self._path, request, expected)


class Agent(Workspace):
    """One of several agents that share a session, told apart by capability.

    Its files and commands are those of the workspace, if there is one.
    """

    def __init__(self, socket_path: Any, capability: list[Any]) -> None:
        super().__init__(socket_path)
        #: Who holds it can act as this agent.
        self.capability = capability

    def spawn(
        self,
        name: str,
        *,
        operations: list[str],
        resources: list[str],
        calls: int,
        children: int = 0,
        minutes: int = 60,
        tokens: int | None = None,
        cost_micros: int | None = None,
        network_bytes: int | None = None,
    ) -> Agent:
        """Starts an agent that may do part of what this one may.

        It is called ``<this agent>/<name>``. Give its program the ``capability``.
        ``tokens``, ``cost_micros`` and ``network_bytes`` are this agent's own
        limits if left out. All it uses counts for this agent as well.
        """
        limits = {"tokens": tokens, "cost_micros": cost_micros, "network_bytes": network_bytes}
        new: dict[str, Any] = {
            "name": name,
            "operations": operations,
            "resources": resources,
            "calls": calls,
            "children": children,
            "minutes": minutes,
            **{name: limit for name, limit in limits.items() if limit is not None},
        }
        return Agent(self._path, self._ask({"spawn": new}, "capability")["capability"])

    def send(self, recipient: str, message: str) -> None:
        """Leaves a message for another agent, or for this one."""
        self._ask({"send": {"to": recipient, "message": message}}, "sent")

    def receive(self, *, wait: float = 0) -> AgentMessage | None:
        """The oldest unread message. Waits up to ``wait`` seconds, at most 30."""
        message = self._ask({"receive": {"wait_ms": int(wait * 1000)}}, "message")["message"]
        return None if message is None else AgentMessage.from_json(message)

    def budget(self) -> dict[str, Any]:
        """What this agent may use at most and has used, as ``limits`` and ``used``.

        ``left`` also counts what those who started it have used. None stands for
        no limit.
        """
        return dict(self._ask({"budget": {}}, "budget")["budget"])

    def _ask(self, request: dict[str, Any], expected: str) -> dict[str, Any]:
        return super()._ask({**request, "capability": self.capability}, expected)


def read_log(path: Any) -> list[dict[str, Any]]:
    """The records of an audit log, unchecked. ``agenttaint-verify`` checks them."""
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines]
