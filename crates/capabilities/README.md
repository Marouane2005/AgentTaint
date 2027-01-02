# agent-os-capabilities

Capability tokens say what one agent may do in one session: which operations, on which resources, how often and until when. The operator issues the first token; every token delegated from it grants the same or less.

An agent presents its whole chain, first token first. Each link must be signed by the issuer and stay within the one above it. A released action counts against the budget of every link, so an agent and all its helpers together never do more than the operator allowed. Revoking a token revokes everything that came from it.

Limits on tokens, money and network bytes are optional. `Budgets` counts them: an action reserves what it needs with its decision, and later charges replace that by what it came to. `plan` says what a charge would be, and `apply` counts it once it is on record, so usage never runs ahead of the log.

Usage and revocations are rebuilt from the audit log, so a restart gives back neither calls nor rights.

| Operation | Resource |
|---|---|
| `mcp_tool` | Tool name, such as `email.send` or `email.*` |
| `http_request` | Address in normal form, such as `https://api.example/v1/*`. Addresses with encoded slashes or dots in the path are never covered. |
| `file_open`, `file_write` | Absolute path |
| `shell_exec` | Absolute path of the working folder |
| `ipc_send`, `agent_spawn` | Name of the other agent, such as `lead/helper` or `lead/*` |

Write prefixes with their final `/`: `https://api.example*` also covers `https://api.example.evil.example`.

**Known limit.** A token is not bound to a key of the agent. Whoever has the chain can use it, in its session and until it ends.

- **Contract version:** `ContractVersion::CURRENT`
- **Invariants:** 9, 10 and 13.
- **Depends on:** `agent-os-contracts`
- **Test:** `cargo test -p agent-os-capabilities`
