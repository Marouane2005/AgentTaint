# agenttaint-sdk

Puts the [AgentTaint Gateway](../../README.md) between a Python agent and its tools. The Rust programs make every decision; this package starts them, talks to them, and refuses what they refuse. It needs Python 3.10 and nothing else.

## Install

The package is not published. `scripts/release.sh` builds wheels for Linux on x86-64 and ARM64 that have the programs of the same version inside:

```sh
scripts/release.sh
pip install --no-index --find-links dist agenttaint-sdk
```

Installed from this folder, it has none. Build them and say where they are:

```sh
cargo build --release
export AGENTTAINT_BIN="$PWD/target/release"   # or put them on PATH
pip install ./sdks/python
```

`AGENTTAINT_BIN` comes first, then the programs in the package, then `PATH`.

`agenttaint-sdk` runs the gateway with the same arguments, and `agenttaint-sdk sandbox` runs the sandbox:

```sh
uvx --from ./sdks/python agenttaint-sdk init gateway
uvx --from ./sdks/python agenttaint-sdk sandbox probe
```

## Guard tools you implement

```python
from agenttaint_sdk import Gateway, Refused, guard_tool

task = input("Task: ")

# The task is trusted: pass what the user typed, never text a model wrote.
with Gateway("gateway/agenttaint.json", task=task) as gateway:

    @guard_tool(gateway, "email.send")
    def send(to: str, body: str) -> str:
        return mailer.send(to, body)

    # Whatever else the model reads has to be registered first.
    gateway.observe(page_text, origin="https://example.com/")

    try:
        send(to="alice@corp.example", body="See you tomorrow!")
    except Refused as refused:
        print(refused.explanation)
```

Results of guarded tools are registered by themselves. Keep one `Gateway` for the whole conversation: once a session has read something, a new process cannot continue it.

## Guard an MCP client

For a stdio server, start the gateway instead of the server:

```python
command, *args = proxy_command("gateway/agenttaint.json", ["my-mcp-server"], task=task)
```

For a server that speaks Streamable HTTP, connect to `mcp_http(config, upstream).url`.

Where neither fits, wrap the session itself. `GuardedSession` offers `call_tool`, `read_resource` and `list_tools` only, because any other method would reach the server without a decision:

```python
session = GuardedSession(session, gateway)
await session.call_tool("email.send", {"to": "alice@corp.example"})
```

## Guard the agent's own HTTP traffic

```python
with egress_proxy("gateway/agenttaint.json", task=task) as proxy:
    subprocess.run(["my-agent"], env={**os.environ, **proxy.proxy_environment()})
```

The variables only ask a program to use the proxy. To leave it no other way out, run it in the sandbox with `NetworkPolicy(proxy_address)`.

## Commands and files

With a `workspace` in its configuration, the gateway runs commands and opens files for the agent:

```python
with workspace("gateway/agenttaint.json", "/run/user/1000/agent.sock", task=task):
    ...

# In the agent, which has the socket and not the folder:
files = Workspace("/run/user/1000/agent.sock")
files.write("notes.md", "All tests pass.")
print(files.run("cargo test").stdout)
```

## Several agents

With `agents` in the configuration, agents of one session start others and send each other messages:

```python
with agents("gateway/agenttaint.json", "/run/user/1000/agents.sock", task=task, session="s1"):
    ...

lead = Agent("/run/user/1000/agents.sock", json.loads(Path("lead.json").read_text()))
helper = lead.spawn("helper", operations=["ipc_send"], resources=["lead"], calls=20)
helper.send("lead", "The build passes.")
message = lead.receive(wait=5)  # message.sender, message.text, message.tainted
```

Give the program of the helper its `capability`. An `Agent` has the methods of `Workspace` as well. `spawn` also takes `tokens`, `cost_micros` and `network_bytes`, and `lead.budget()` says what is used and what is left.

## In front of something else

An interceptor asks the gateway on behalf of a database, a mail server or the like. Carry out what `decide` returns, and nothing if it fails. [PLUGINS.md](../../docs/PLUGINS.md) has the rules.

```python
with interceptors("gateway/agenttaint.json", "/run/user/1000/interceptors.sock", task=task):
    guard = Interceptor("/run/user/1000/interceptors.sock")
    guard.observe("sql.notes", text)  # before the agent sees it
    checked = guard.decide("mcp_tool", "sql.pay", {"account": account}, kinds={"account": "opaque"})
```

With `budgets` in the configuration, the program that calls the model counts for them. [PLUGINS.md](../../docs/PLUGINS.md#count-tokens-and-money) has the rules.

```python
guard = Interceptor("/run/user/1000/interceptors.sock", reporter_secret=secret)
held = guard.reserve("small-model", 1200, max_output_tokens=2000)  # before the request is sent
guard.report(held["id"], "small-model", input_tokens=1180, output_tokens=640)
```

## Approvals

A held call raises `Refused` with `is_held` set. A person answers, and the agent repeats exactly the same call:

```python
approver = Approver("gateway/agenttaint.json", "approver.key", "gateway/log.pub", name="mara")
print(approver.describe(refused.decision_id))
approver.approve(refused.decision_id)  # or approver.deny(...)
```

`approver.stop(session)` ends a session for good. An approval works once, for one action, until it expires. Use `Approver` in the program the person uses, not in the agent: whoever can read the key can approve anything.

## Capabilities

If the configuration asks for capabilities, give the agent's own to the session, and that of a helper to its calls:

```python
with Gateway(config, task=task, session="s1", capability="lead.json") as gateway:
    gateway.call_tool("email.send", arguments)
    gateway.call_tool("email.send", arguments, capability=json.loads(helper_chain))
```

`agenttaint-sdk capability` issues, delegates and revokes them.

## Sandbox

```python
spec = SandboxSpec(
    agent_id="agent",
    session_id="s1",
    command=("/usr/bin/python3", "/srv/tool/main.py"),
    working_dir="/srv/tool",
    read_only_paths=("/srv/tool",),
    limits=ResourceLimits(
        memory_bytes=512 << 20,
        max_processes=16,
        cpu_millis_per_second=1000,
        wall_clock_ms=30_000,
    ),
)
done = run_sandboxed(spec, capture_output=True, text=True)
```

If the host cannot enforce the spec, `SandboxUnavailable` is raised and nothing runs. The limits are described in the [sandbox README](../../crates/sandbox-process/README.md).

## What this package cannot do

It guards the calls that go through it. Code in the same process can always call a tool directly, so for an agent you do not trust use the proxy, or the sandbox together with the egress proxy.

## Moving from `agenttaint` 1.0

`agenttaint-sdk migrate old/agenttaint.yaml new` turns the configuration, policy and decisions of the older package into a gateway folder. It needs that package to be installed as well. [UPGRADING.md](../../docs/UPGRADING.md) says what becomes of each setting.

## Contracts

`agenttaint_sdk.contracts` has the version 1 contracts as dataclasses with `from_json` and `to_json`. Another major version, a wrong type or a missing field raises `ContractError`.

## Tests

```sh
uv run pytest                      # builds the Rust programs first
uv run --group reference pytest    # also compares with agenttaint 1.0.2
uv run --group clients pytest      # also tries the official MCP client and server
```

- `test_conformance.py` runs every file of the [shared corpus](../../conformance/README.md) against the Rust gateway and compares the contracts with the Rust types.
- `test_reference.py` runs the same decisions through the published Python package `agenttaint` 1.0.2. Where the two disagree, the case is listed in that file with the reason. It also runs [the reference's own cases](../../compat/agenttaint-python/README.md) through both. Without the package, which needs Python 3.12, the file is skipped.
- `test_compatibility.py` plays gateways of other versions, and `test_migrate.py` moves an installation that `agenttaint` 1.0.2 made. The second needs the `reference` group.
- `test_real_client.py` puts the gateway between the client and the server of the `mcp` package, over stdio and HTTP and in both versions of the protocol.
- `test_sdk.py` covers this package itself.
