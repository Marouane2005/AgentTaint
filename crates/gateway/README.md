# agent-os-gateway

The AgentTaint Gateway: the only crate that composes the others. It turns MCP messages and HTTP requests into actions, runs the decision path and enforces the answer.

An action can only be carried out with a `Permit`, and a `Permit` only exists once its decision is on disk. Forwarded messages are rebuilt from the permit, so the server gets exactly what was checked.

As a library, use `McpFirewall` for MCP sessions and `Gateway::authorize_http` and `Gateway::authorize_redirect` for HTTP. `McpHttp`, `Egress` and `Dashboard` serve the same decisions over HTTP on a loopback address. An HTTP caller must not follow redirects on its own and must check the address a name resolves to. The `agenttaint-gateway` command is described in the [main README](../../README.md).

- **Contract version:** `ContractVersion::CURRENT`
- **Invariants:** 1, 2, 6, 8, 14, 15, and end-to-end tests of 4, 5, 7, 12 and 16.
- **Depends on:** `contracts`, `taint-engine`, `policy-engine` and `audit-log`
- **Test:** `cargo test -p agent-os-gateway` (one test needs the `openssl` command)
