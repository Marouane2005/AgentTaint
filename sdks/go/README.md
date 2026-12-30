# AgentTaint SDK for Go

Puts the [AgentTaint Gateway](../../README.md) between a Go agent and its tools. The Rust programs make every decision; this package starts them, talks to them, and refuses what they refuse. It needs Go 1.27, no cgo and no other module. The SDKs for [Python](../python/README.md) and [TypeScript](../typescript/README.md) do the same.

## Install

The module is not published, and the programs are not part of it. Build them, say where they are, and point your module at this folder:

```sh
cargo build --release
export AGENTTAINT_BIN="$PWD/target/release"   # or put them on PATH

# in your project:
go mod edit -require=agenttaint@v0.0.0 -replace=agenttaint=/path/to/sdks/go
```

## Guard tools you implement

```go
// The task is trusted: pass what the user typed, never text a model wrote.
gateway, err := agenttaint.Open("gateway/agenttaint.json", agenttaint.Options{Task: task})
if err != nil {
	return err
}
defer gateway.Close()

send := agenttaint.GuardTool(gateway, "email.send", func(ctx context.Context, m Mail) (Receipt, error) {
	return mailer.Send(ctx, m)
})

// Whatever else the model reads has to be registered first.
if _, err := gateway.Observe(pageText, agenttaint.Source{Origin: "https://example.com/"}); err != nil {
	return err
}

receipt, err := send(ctx, Mail{To: "alice@corp.example", Body: "See you tomorrow!"})
var refused *agenttaint.Refused
if errors.As(err, &refused) {
	fmt.Println(refused)
}
```

Results and errors of guarded tools are registered by themselves. Keep one `Gateway` for the whole conversation: once a session has read something, a new process cannot continue it.

Every other failure matches one of `ErrGateway`, `ErrContract`, `ErrProgramNotFound` and `ErrSandboxUnavailable` with `errors.Is`. After any of them, nothing was allowed.

## Guard an MCP client

For a stdio server, start the gateway instead of the server:

```go
command, err := agenttaint.ProxyCommand("gateway/agenttaint.json", []string{"my-mcp-server"}, "", options)
transport := &mcp.CommandTransport{Command: exec.Command(command[0], command[1:]...)}
```

For a server that speaks Streamable HTTP, connect to the `URL` of `agenttaint.MCPServer(config, upstream, "", options)`.

Where neither fits, send each request through `Forward`. It takes the method of any client library, here the official one:

```go
params := &mcp.CallToolParams{Name: "email.send", Arguments: mail}
result, err := agenttaint.Forward(ctx, gateway, "tools/call", params, session.CallTool)
```

A request sent without it reaches the server without a decision. That goes for `tools/list` too: servers write their descriptions.

## Guard the agent's own HTTP traffic

```go
proxy, err := agenttaint.EgressProxy("gateway/agenttaint.json", "", options)
agent := exec.Command("my-agent")
agent.Env = append(os.Environ(), proxy.ProxyEnvironment()...)
```

The variables only ask a program to use the proxy. To leave it no other way out, run it in the sandbox with `Network: agenttaint.NetworkPolicy{ProxyOnly: &agenttaint.ProxyOnly{Address: address}}`.

## Commands and files

With a `workspace` in its configuration, the gateway runs commands and opens files for the agent:

```go
listener, err := agenttaint.ServeWorkspace("gateway/agenttaint.json", "/run/user/1000/agent.sock", options)

// In the agent, which has the socket and not the folder:
files := agenttaint.NewWorkspace("/run/user/1000/agent.sock")
err = files.Write(ctx, "notes.md", "All tests pass.")
done, err := files.Run(ctx, "cargo test", "")
```

If `ctx` ends first, the call returns, but a command that already runs goes on until its time limit.

## Several agents

With `agents` in the configuration, agents of one session start others and send each other messages:

```go
listener, err := agenttaint.ServeAgents("gateway/agenttaint.json", "/run/user/1000/agents.sock", options)

lead := agenttaint.NewAgent("/run/user/1000/agents.sock", capability) // the content of lead.json
helper, err := lead.Spawn(ctx, "helper", agenttaint.Grant{
	Operations: []agenttaint.OperationKind{agenttaint.IPCSend}, Resources: []string{"lead"}, Calls: 20,
})
err = helper.Send(ctx, "lead", "The build passes.")
message, err := lead.Receive(ctx, 5*time.Second) // message.Sender, message.Text, message.Tainted
```

Give the program of the helper its `Capability()`. An `Agent` has the methods of `Workspace` as well. A `Grant` can also limit `Tokens`, `CostMicros` and `NetworkBytes`, and `lead.Budget(ctx)` says what is used and what is left.

## In front of something else

An interceptor asks the gateway on behalf of a database, a mail server or the like. Carry out what `Decide` returns, and nothing if it fails. [PLUGINS.md](../../docs/PLUGINS.md) has the rules.

```go
listener, err := agenttaint.ServeInterceptors("gateway/agenttaint.json", socket, agenttaint.Options{Task: task})
// …
guard := agenttaint.NewInterceptor(socket)
_, err = guard.Observe(ctx, "sql.notes", text) // before the agent sees it
err = guard.Decide(ctx, agenttaint.Action{
	Operation: agenttaint.MCPTool, Target: "sql.pay",
	Arguments: map[string]any{"account": account},
	Kinds:     map[string]agenttaint.ArgumentKind{"account": "opaque"},
}, &checked)
```

With `budgets` in the configuration, the program that calls the model counts for them. [PLUGINS.md](../../docs/PLUGINS.md#count-tokens-and-money) has the rules.

```go
guard.ReporterSecret = secret
most := uint64(2000)
held, err := guard.Reserve(ctx, agenttaint.ModelRequest{ // before the request is sent
	Model: "small-model", InputTokens: 1200, MaxOutputTokens: &most,
})
used, err := guard.Report(ctx, held.ID, "small-model", 1180, 640)
```

## Approvals

A held call ends in a `*Refused` for which `Held()` is true. A person answers, and the agent repeats exactly the same call:

```go
approver := agenttaint.Approver{Config: config, Key: "approver.key", LogPublicKey: "gateway/log.pub", Name: "mara"}
shown, err := approver.Describe(refused.DecisionID)
err = approver.Approve(refused.DecisionID, 0) // or approver.Deny(...)
```

`approver.Stop(session)` ends a session for good. An approval works once, for one action, until it expires. Use `Approver` in the program the person uses, not in the agent: whoever can read the key can approve anything.

## Capabilities

If the configuration asks for capabilities, give the agent's own to the session, and that of a helper to its calls:

```go
options := agenttaint.Options{Task: task, Session: "s1", Capability: "lead.json"}
permitted, err := gateway.CallToolAs(helperChain, "email.send", mail)
```

## Sandbox

```go
done, err := agenttaint.RunSandboxed(ctx, agenttaint.SandboxSpec{
	AgentID:       "agent",
	SessionID:     "s1",
	Command:       []string{"/usr/bin/python3", "/srv/tool/main.py"},
	WorkingDir:    "/srv/tool",
	ReadOnlyPaths: []string{"/srv/tool"},
	Limits: agenttaint.ResourceLimits{
		MemoryBytes: 512 << 20, MaxProcesses: 16, CPUMillisPerSecond: 1000, WallClockMS: 30_000,
	},
}, nil)
```

If the host cannot enforce the spec, the error is `ErrSandboxUnavailable` and nothing runs. The limits are described in the [sandbox README](../../crates/sandbox-process/README.md).

## What this package cannot do

It guards the calls that go through it. Code in the same process can always call a tool directly, so for an agent you do not trust use the proxy, or the sandbox together with the egress proxy.

## Contracts

`ReadContract[agenttaint.PolicyDecision](data)` reads a message as strictly as the Rust types do. Another major version, a wrong type or a missing field is `ErrContract`. Write contracts with `encoding/json/v2`: the older package turns an empty list into `null`.

## Tests

```sh
go vet ./...
go test -count=1 -race ./...   # builds the Rust programs first
```

`conformance_test.go` runs every file of the [shared corpus](../../conformance/README.md) against the Rust gateway and compares the contracts with the Rust types. `compatibility_test.go` plays gateways of other versions. `sdk_test.go` covers this package itself.
