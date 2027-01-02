# Plugins

Two parts of AgentTaint can be replaced or added without changing it: what sits in front of a thing agents act on (an interceptor), and what runs their commands (a sandbox backend). Both are programs of their own, in any language.

## Interceptors

AgentTaint itself covers MCP, HTTP, commands and files. An interceptor covers something else, such as a database, a mail server or a payment service. It asks before it lets an action pass, and hands in what the agent gets to read. It never decides.

```sh
agenttaint-gateway interceptors --config demo/agenttaint.json --task "…" --listen /run/user/1000/interceptors.sock
```

`proxy` and `serve-mcp` take `--interceptors SOCKET` instead, so that MCP and the interceptor share one session. What the agent read through one then counts in the other.

The SDKs have an `Interceptor` class. In Python:

```python
from agenttaint_sdk import Interceptor

guard = Interceptor("/run/user/1000/interceptors.sock")

def pay(account, memo):
    # Raises Refused or GatewayError: then nothing is paid.
    checked = guard.decide(
        "mcp_tool", "sql.pay", {"account": account, "memo": memo}, kinds={"account": "opaque"}
    )
    database.pay(**checked)

def notes():
    text = database.notes()
    guard.observe("sql.notes", text)  # before the agent sees it
    return text
```

### The protocol

A Unix socket; one connection per request; one JSON object on one line; one JSON object back. Every request has `contract_version`, the version the interceptor was written for. Every answer has that of the gateway, since 1.8. If its major version is another one, take the answer for a no.

| Request | Answer |
| --- | --- |
| `{"hello": {}}` | `{"hello": {"contract_version", "session"}}`. Also shows that the gateway is alive. |
| `{"decide": {"operation", "target", "arguments", "kinds"}}` | `{"allowed": {"id", "operation", "target", "arguments"}}` or `{"refused": {"id", "verdict", "reason", "explanation"}}` |
| `{"observe": {"origin", "content"}}` | `{"span": id}` |
| `{"reserve": {"model", "input_tokens", "max_output_tokens"}}` | `{"reserved": {"id", "tokens", "cost_micros"}}` or `{"refused": …}`. Since 1.10. |
| `{"usage": {"id", "model", "input_tokens", "output_tokens"}}` | `{"counted": {"tokens", "cost_micros"}}`. Since 1.10. |

- `operation` is one of `mcp_tool` (any named operation), `http_request`, `shell_exec`, `file_open`, `file_write`, `ipc_send` and `agent_spawn`. Policies and capabilities refer to it and to `target`. The target `workspace` is the gateway's own and is refused here.
- `kinds` is optional and names arguments that are more sensitive than they look: `url`, `host`, `path`, `command`, `recipient` or `opaque`. The operator can set kinds and a risk for a target under `tools` in the configuration, which has the last word. An unknown target has the risk `default_risk`.
- With `verdict` `CONFIRM`, a person can approve the action. Repeat exactly the same request afterwards.
- A `capability` next to `decide` or `reserve` says which agent acts, if agents have their own.
- Anything wrong is answered with `{"error": text}`. Requests can have up to 4 MiB.

### What an interceptor has to do

1. Let nothing pass without `allowed`. A refusal, an error, a timeout, a closed connection and an answer of another major version all mean no.
2. Carry out the `arguments` of the answer, not the ones it sent.
3. Read a request the way the thing behind it does. If they differ, the check covers something else than what happens.
4. Call `observe` before the agent sees any content, and withhold the content if that fails.

Decisions made this way are logged, approved, limited and replayed like all others. The socket can only be opened by the user who runs the gateway. An agent that reaches it anyway cannot vouch for anything: content is always untrusted, and calling an argument harmless has no effect.

### Count tokens and money

The program that calls a model for the agents can hold them to the [budgets](../README.md#limit-tokens-money-and-network-traffic) in their capabilities. It has a secret for that, which the operator puts into the file that `reporter_secret_file` names, and sends it as `reporter_secret` with each of the two requests:

```python
guard = Interceptor("/run/user/1000/interceptors.sock", reporter_secret=secret)

def complete(prompt, capability):
    # Raises Refused if there is not enough left: then nothing is sent.
    held = guard.reserve("small-model", count_tokens(prompt), max_output_tokens=2000, capability=capability)
    answer = model.complete(prompt, max_tokens=2000)
    guard.report(held["id"], "small-model", input_tokens=answer.input_tokens, output_tokens=answer.output_tokens)
    return answer
```

- `model` has to be in the price table of the configuration. Without `max_output_tokens`, the one of the table is reserved.
- A reservation is a decision like any other, with the operation `mcp_tool` and the target `model.<name>`. The capability has to grant that.
- Report once. Without a report, all that was reserved stays counted, so report zeros for a request that was never sent.
- Do not let the agent read the secret. Whoever has it can report less than was used.

## Sandbox backends

`workspace.sandbox` in the configuration names the program that runs commands. Three come with AgentTaint: `agenttaint-sandbox`, `agenttaint-sandbox-ebpf` and `agenttaint-sandbox-microvm`. Another one has to offer the same two commands:

- `check --spec FILE` exits with 0 if this host can enforce the whole spec, and with 125 and a reason if not.
- `run --spec FILE` runs the program of the spec, passes on input, output and exit code, and exits with 125 if it did not run it.

The spec is the `SandboxSpec` of the contracts. A backend that cannot enforce a part of it must refuse, never leave it out. [`conformance/sandbox`](../conformance/sandbox) is the test suite that all three pass; include it as they do.

Since 1.11: if the configuration has `workspace.files`, both commands also get `--files SOCKET` and a `--programs FOLDER` for each of its `programs`. The backend then has to ask at the socket before the program uses a file, as the [process sandbox](../crates/sandbox-process/README.md#deciding-on-each-file) does. What the gateway allowed counts as done, so the backend must not ask about an access that would fail: the gateway would take old content for new. A backend without this mode has to refuse the options. The gateway withholds the output of one that never asked, and tells the agent that the command was not run.

## Versions

A plugin works with every gateway of the same major version, older or newer. Another major version is refused on both sides, and nothing is let through. [UPGRADING.md](UPGRADING.md) says who checks what, and how to upgrade.
