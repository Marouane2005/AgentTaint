# agenttaint-sdk for TypeScript

Puts the [AgentTaint Gateway](../../README.md) between a Node.js agent and its tools. The Rust programs make every decision; this package starts them, talks to them, and refuses what they refuse. It needs Node.js 22 and nothing else. The [Python SDK](../python/README.md) does the same for Python.

## Install

The package is not published, and the programs are not part of it. Build both and say where the programs are:

```sh
cargo build --release
export AGENTTAINT_BIN="$PWD/target/release"   # or put them on PATH

cd sdks/typescript && npm ci && npm pack       # then, in your project:
npm install /path/to/agenttaint-sdk-0.1.0.tgz
```

## Guard tools you implement

```ts
import { Gateway, Refused, guardTool } from "agenttaint-sdk";

// The task is trusted: pass what the user typed, never text a model wrote.
const gateway = new Gateway("gateway/agenttaint.json", { task });

const send = guardTool(gateway, "email.send", (mail: { to: string; body: string }) =>
  mailer.send(mail),
);

// Whatever else the model reads has to be registered first.
await gateway.observe(pageText, { origin: "https://example.com/" });

try {
  await send({ to: "alice@corp.example", body: "See you tomorrow!" });
} catch (error) {
  if (!(error instanceof Refused)) throw error;
  console.log(error.message);
}
await gateway.close();
```

Results of guarded tools are registered by themselves. Keep one `Gateway` for the whole conversation: once a session has read something, a new process cannot continue it. The process ends with `close`, or by itself in an `await using` declaration.

## Guard an MCP client

For a stdio server, start the gateway instead of the server:

```ts
const [command, ...args] = proxyCommand("gateway/agenttaint.json", ["my-mcp-server"], { task });
await client.connect(new StdioClientTransport({ command, args }));
```

For a server that speaks Streamable HTTP, connect to `(await mcpHttp(config, upstream)).url`.

Where neither fits, wrap the client itself. `GuardedClient` offers `callTool`, `readResource` and `listTools` only, because any other method would reach the server without a decision:

```ts
const guarded = new GuardedClient(client, gateway);
await guarded.callTool({ name: "email.send", arguments: { to: "alice@corp.example" } });
```

## Guard the agent's own HTTP traffic

```ts
const proxy = await egressProxy("gateway/agenttaint.json", { task });
spawn("my-agent", { env: { ...process.env, ...proxy.proxyEnvironment() } });
```

The variables only ask a program to use the proxy, and `fetch` in Node.js ignores them unless `NODE_USE_ENV_PROXY=1` is set. With it, `fetch` also tunnels plain HTTP, so the proxy sees only the host and port. To leave a program no other way out, run it in the sandbox with `network: { proxy_only: { address } }`.

## Commands and files

With a `workspace` in its configuration, the gateway runs commands and opens files for the agent:

```ts
await workspace("gateway/agenttaint.json", "/run/user/1000/agent.sock", { task });

// In the agent, which has the socket and not the folder:
const files = new Workspace("/run/user/1000/agent.sock");
await files.write("notes.md", "All tests pass.");
console.log((await files.run("cargo test")).stdout);
```

## Several agents

With `agents` in the configuration, agents of one session start others and send each other messages:

```ts
await agents("gateway/agenttaint.json", "/run/user/1000/agents.sock", { task, session: "s1" });

const lead = new Agent("/run/user/1000/agents.sock", JSON.parse(readFileSync("lead.json", "utf8")));
const helper = await lead.spawn("helper", { operations: ["ipc_send"], resources: ["lead"], calls: 20 });
await helper.send("lead", "The build passes.");
const message = await lead.receive(5000); // message.sender, message.text, message.tainted
```

Give the program of the helper its `capability`. An `Agent` has the methods of `Workspace` as well. `spawn` also takes `tokens`, `cost_micros` and `network_bytes`, and `lead.budget()` says what is used and what is left.

## In front of something else

An interceptor asks the gateway on behalf of a database, a mail server or the like. Carry out what `decide` returns, and nothing if it fails. [PLUGINS.md](../../docs/PLUGINS.md) has the rules.

```ts
await using _ = await interceptors("gateway/agenttaint.json", socket, { task });
const guard = new Interceptor(socket);
await guard.observe("sql.notes", text); // before the agent sees it
const checked = await guard.decide({
  operation: "mcp_tool",
  target: "sql.pay",
  arguments: { account },
  kinds: { account: "opaque" },
});
```

With `budgets` in the configuration, the program that calls the model counts for them. [PLUGINS.md](../../docs/PLUGINS.md#count-tokens-and-money) has the rules.

```ts
const reporter = new Interceptor(socket, { reporterSecret });
const model = "small-model";
const held = await reporter.reserve({ model, inputTokens: 1200, maxOutputTokens: 2000 }); // before the request is sent
await reporter.report(held.id, { model, inputTokens: 1180, outputTokens: 640 });
```

## Approvals

A held call throws `Refused` with `isHeld` set. A person answers, and the agent repeats exactly the same call:

```ts
const approver = new Approver({ config, key: "approver.key", logPublicKey: "gateway/log.pub", name: "mara" });
console.log(await approver.describe(refused.decisionId));
await approver.approve(refused.decisionId); // or approver.deny(...)
```

`approver.stop(session)` ends a session for good. An approval works once, for one action, until it expires. Use `Approver` in the program the person uses, not in the agent: whoever can read the key can approve anything.

## Capabilities

If the configuration asks for capabilities, give the agent's own to the session, and that of a helper to its calls:

```ts
const gateway = new Gateway(config, { task, session: "s1", capability: "lead.json" });
await gateway.callTool("email.send", mail, { capability: JSON.parse(helperChain) });
```

## Sandbox

```ts
const done = await runSandboxed({
  agent_id: "agent",
  session_id: "s1",
  command: ["/usr/bin/python3", "/srv/tool/main.py"],
  working_dir: "/srv/tool",
  read_only_paths: ["/srv/tool"],
  limits: {
    memory_bytes: 512 * 2 ** 20,
    max_processes: 16,
    cpu_millis_per_second: 1000,
    wall_clock_ms: 30_000,
  },
});
```

If the host cannot enforce the spec, `SandboxUnavailable` is thrown and nothing runs. The limits are described in the [sandbox README](../../crates/sandbox-process/README.md).

## What this package cannot do

It guards the calls that go through it. Code in the same process can always call a tool directly, so for an agent you do not trust use the proxy, or the sandbox together with the egress proxy.

## Contracts

`readContract("PolicyDecision", value)` checks a decoded message and returns it typed, with the same field names as the JSON. Another major version, a wrong type or a missing field throws `ContractError`. So does a whole number above 2^53 - 1 in a contract field, which JavaScript cannot hold exactly. Inside the free-form `value` of an argument, `JSON.parse` has already rounded it.

## Tests

```sh
npm ci
npm run check   # types
npm test        # builds the Rust programs first; needs Node.js 24
```

`conformance.test.ts` runs every file of the [shared corpus](../../conformance/README.md) against the Rust gateway and compares the contracts with the Rust types. `compatibility.test.ts` plays gateways of other versions. `real_client.test.ts` puts the gateway between the official MCP client and server, over stdio and HTTP and in both versions of the protocol. `sdk.test.ts` covers this package itself.
