# Connect Dify over HTTP

Dify reaches MCP servers over streamable HTTP or the older SSE transport. It
does not launch a stdio process. AgentTaint's proxy can listen on HTTP while the
server it protects stays a stdio child.

```bash
export AGENTTAINT_CONFIRM_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
# Required when --host is not 127.0.0.1, localhost or ::1. Send it as
# Authorization: Bearer <token> from Dify's MCP server headers.
export AGENTTAINT_HTTP_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"

agenttaint proxy --config ~/agenttaint/agenttaint.yaml --transport http \
  --host 127.0.0.1 --port 8091
```

`--demo-backend` protects the built-in mock inbox instead of `backend.command`.

In Dify, under Integrations, Tools, MCP, add a server:

| Field | Value |
|---|---|
| Transport | Streamable HTTP |
| Server URL | `http://127.0.0.1:8091/mcp` |
| Header | `Authorization: Bearer $AGENTTAINT_HTTP_TOKEN` (omit on loopback if the token is unset) |

An older Dify that only speaks SSE uses `http://127.0.0.1:8091/sse`. The POST
endpoint it is redirected to is `/messages/` on the same origin.

`GET /healthz` on that port answers `{"status":"ok"}` and does not need the token.

## What this does and does not do

* The downstream server is still started on stdio. HTTP is only the side Dify
  connects to.
* One proxy process is one `--agent-id` and one provenance session. A read and a
  later send through that process share the gateway, which is what a Dify
  workflow needs. A second client on the same process shares that session too.
  Run one proxy per Dify app.
* Listening on a non-loopback address without `AGENTTAINT_HTTP_TOKEN` is refused.
  The token is a shared secret, not a per-user login.
* DNS-rebinding checks allow `127.0.0.1`, `localhost` and `::1` by default. If
  Dify connects by another hostname, set `AGENTTAINT_HTTP_ALLOWED_HOSTS` to that
  `host:*` value (comma-separated). An empty list is not accepted.
* Resources, prompts and sampling are still not proxied.
* A draft Dify workflow that reads the mock inbox, asks a model for one send,
  and shows a person the call when AgentTaint stops it is in
  [docs/examples/dify-email-assistant.draft.yml](examples/dify-email-assistant.draft.yml).
  It was written from Dify's DSL and has not been imported into a Dify workspace.
  Replace the model placeholders and the MCP server id (`agenttaint-mail-demo`)
  with the server created above before importing it.

The enforcement path is the same protocol proxy the stdio tests use
(`docs/mcp_compatibility_m10.md`).
