# agent-os-gateway

The AgentTaint Gateway: the only crate that composes the others. It turns MCP messages and HTTP requests into actions, runs the decision path and enforces the answer.

An action can only be carried out with a `Permit`, and a `Permit` only exists once its decision is on disk. Forwarded messages are rebuilt from the permit, so the server gets exactly what was checked.

As a library, use `McpFirewall` for MCP sessions and `Gateway::authorize_http` and `Gateway::authorize_redirect` for HTTP. `McpHttp`, `Egress` and `Dashboard` serve the same decisions over HTTP on a loopback address. `Workspace` carries out commands and file access behind a Unix socket; it starts `agenttaint-sandbox`, which has to lie next to `agenttaint-gateway`. `Interceptors` decides for programs of others that sit in front of something else ([docs/PLUGINS.md](../../docs/PLUGINS.md)). `Agents` does the same as `Workspace` for several agents of one session, and lets them start others and send messages. An HTTP caller must not follow redirects on its own and must check the address a name resolves to. `Fleet` is one page for many gateways and tenants, from the copies that `agenttaint-collector` keeps; it reads those files and does not depend on that crate. It has no approver's key. To answer or stop, it signs a request that a command of the operator's takes to `apply` on the gateway's machine (`agenttaint-gateway fleet apply`), which checks it against `fleet` in that gateway's configuration and uses the approver's key there. `Replay` makes the decisions of a recording again and compares them with the log. The `agenttaint-gateway` command is described in the [main README](../../README.md).

Tenants are kept apart by giving each a configuration, keys, logs and a gateway process of its own; nothing is shared. On an 8-core machine with 64 of them at work, a decision takes 0.5 ms at p50 and 0.8 ms at p99 with the logs in memory. On disk, each one waits until its record is safe: on the shared disk of the same machine that made it 1.6 ms and 18 ms, which misses the target of 10 ms at p99. `cargo bench -p agent-os-gateway --bench tenants` measures yours.

- **Contract version:** `ContractVersion::CURRENT`
- **Invariants:** 1, 2, 6, 8, 9, 10, 11, 13, 14, 15, and end-to-end tests of 4, 5, 7, 12 and 16.
- **Depends on:** `contracts`, `taint-engine`, `policy-engine`, `audit-log`, `compliance-export`, `capabilities`, `policy-dsl`, `replay-db`, `scheduler`, `kernel-bus` and `graphql-inspect`
- **Test:** `cargo test -p agent-os-gateway` (one test needs the `openssl` command, and two open the dashboard and the fleet page in Chrome if that and Node.js 22 are installed; with `AGENTTAINT_BROWSER=1` they fail without them, and `AGENTTAINT_SCREENSHOTS` names a folder for pictures)
