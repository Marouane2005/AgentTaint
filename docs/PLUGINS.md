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

A Unix socket; one connection per request; one JSON object on one line; one JSON object back. Every request has `contract_version`, the version the interceptor was written for.

| Request | Answer |
| --- | --- |
| `{"hello": {}}` | `{"hello": {"contract_version", "session"}}`. Also shows that the gateway is alive. |
| `{"decide": {"operation", "target", "arguments", "kinds"}}` | `{"allowed": {"id", "operation", "target", "arguments"}}` or `{"refused": {"id", "verdict", "reason", "explanation"}}` |
| `{"observe": {"origin", "content"}}` | `{"span": id}` |

- `operation` is one of `mcp_tool` (any named operation), `http_request`, `shell_exec`, `file_open`, `file_write`, `ipc_send` and `agent_spawn`. Policies and capabilities refer to it and to `target`. The target `workspace` is the gateway's own and is refused here.
- `kinds` is optional and names arguments that are more sensitive than they look: `url`, `host`, `path`, `command`, `recipient` or `opaque`. The operator can set kinds and a risk for a target under `tools` in the configuration, which has the last word. An unknown target has the risk `default_risk`.
- With `verdict` `CONFIRM`, a person can approve the action. Repeat exactly the same request afterwards.
- A `capability` next to `decide` says which agent acts, if agents have their own.
- Anything wrong is answered with `{"error": text}`. Requests can have up to 4 MiB.

### What an interceptor has to do

1. Let nothing pass without `allowed`. A refusal, an error, a timeout and a closed connection all mean no.
2. Carry out the `arguments` of the answer, not the ones it sent.
3. Read a request the way the thing behind it does. If they differ, the check covers something else than what happens.
4. Call `observe` before the agent sees any content, and withhold the content if that fails.

Decisions made this way are logged, approved, limited and replayed like all others. The socket can only be opened by the user who runs the gateway. An agent that reaches it anyway cannot vouch for anything: content is always untrusted, and calling an argument harmless has no effect.

## Sandbox backends

`workspace.sandbox` in the configuration names the program that runs commands. Three come with AgentTaint: `agenttaint-sandbox`, `agenttaint-sandbox-ebpf` and `agenttaint-sandbox-microvm`. Another one has to offer the same two commands:

- `check --spec FILE` exits with 0 if this host can enforce the whole spec, and with 125 and a reason if not.
- `run --spec FILE` runs the program of the spec, passes on input, output and exit code, and exits with 125 if it did not run it.

The spec is the `SandboxSpec` of the contracts. A backend that cannot enforce a part of it must refuse, never leave it out. [`conformance/sandbox`](../conformance/sandbox) is the test suite that all three pass; include it as they do.

## Versions and upgrades

Everything that crosses a process boundary or is stored has a contract version, `major.minor`.

- **A new minor version** adds something. Older plugins, SDKs, logs, capabilities and configurations keep working. A plugin written for 1.0 can talk to a gateway with 1.4.
- **A new major version** changes or removes something. A program refuses another major version instead of guessing, so nothing half-works: old plugins get an error and let nothing pass, and an old log does not open.

To move to a new major version:

1. Let the sessions end, and stop the gateway and the dashboard. A session does not continue across versions.
2. With the **old** programs, export a bundle (`agenttaint-gateway export`) and check it with `agenttaint-verify-bundle`. Keep the old `agenttaint-verify`, `agenttaint-verify-bundle` and public keys with it: they are what reads it later.
3. Install the new programs and the plugins and SDKs built for them. All of them have to have the same major version.
4. Keep the keys and the policies. Point `audit_log`, `approvals_dir`, `recording` and `revocations_dir` to new, empty places. Roles are kept in the approver's log, so give them again.
5. Issue capabilities again. Those of the old version are refused.
6. Check the policy (`agenttaint-policy check`), then start. To go back, start the old programs with the old places.
