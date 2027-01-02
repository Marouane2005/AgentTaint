# Configuration reference (`agenttaint.yaml`, version 1)

`agenttaint init` writes a commented template. Every string may contain
`${NAME}` placeholders, filled from the process environment first and then from
the `.env` file next to the config. A placeholder that is set nowhere is an
error (the CLI refuses to start rather than guessing).

```yaml
version: 1
agent_id: agent_default
policy:
  file: ./policies/provenance_policy.yaml
  trust_registry: ./policies/trust_registry.yaml
storage:
  database_url: ${AGENTTAINT_DATABASE_URL}
  security_database_url: ${AGENTTAINT_SECURITY_DB_URL}
backend:
  command: ["npx", "-y", "@modelcontextprotocol/server-filesystem", "./sandbox"]
dashboard:
  host: 127.0.0.1
  port: 8080
  auth: required
observability:
  json_log: ""        # "", "stderr" or a file path
  otel: false
  service_name: agenttaint
```

| Key | Default | Meaning |
|-----|---------|---------|
| `version` | `1` | Config schema version. Other values are rejected. |
| `agent_id` | `agent_default` | Agent identity recorded on decisions for calls through this proxy. |
| `policy.file` | packaged default | Cedar-backed provenance policy (`engine: cedar`). Relative paths resolve from the config's directory. |
| `policy.trust_registry` | packaged default | Per-tool `default_risk` (LOW/MEDIUM/HIGH), `result_origin` and `integration_trust`. |
| `storage.database_url` | in-memory | Provenance graph and audit log (SQLAlchemy URL). Use `sqlite+pysqlite:////abs/path.db` or `postgresql+psycopg://user:pass@host/db`. In-memory loses everything on exit and cannot be shared with the dashboard. |
| `storage.security_database_url` | none | Confirmation queue and replay nonces. Required for `agenttaint approve` and dashboard approvals. May be the same database as above. |
| `backend.command` | none | Argument list (or a shell-style string) that starts the protected MCP server on stdio. |
| `backend.url` | none | Streamable HTTP address of a remote MCP server to protect, instead of `backend.command` (set one, not both). |
| `dashboard.host` / `port` | `127.0.0.1` / `8080` | Bind address for `agenttaint dashboard`. |
| `dashboard.auth` | `required` | `required`: every `/api/v1` route except `/api/v1/health` needs the dashboard token. `mutations`: only POST routes. `off`: no token, allowed on loopback only. |
| `observability.json_log` | off | One JSON object per decision (`agenttaint.decision.v1`) to `stderr` or appended to a file (relative paths resolve from the config's directory). `stdout` is rejected: the MCP protocol uses it. See [operations.md](operations.md#logs-and-telemetry). |
| `observability.otel` | `false` | Export decisions as OpenTelemetry spans and metrics over OTLP/HTTP, configured by the standard `OTEL_EXPORTER_OTLP_*` variables. Needs `pip install 'agenttaint[otel]'`; the proxy refuses to start if it is on and the extra is missing. |
| `observability.service_name` | `agenttaint` | OpenTelemetry `service.name`. |

Unknown keys in `agenttaint.yaml` (for example `polcy:` instead of `policy:`) are
reported with a "did you mean" hint: the proxy and dashboard print a warning to stderr
and `agenttaint doctor` reports a failed check. Set `AGENTTAINT_STRICT_CONFIG=1` to make
them errors; a later release will make that the default. Keys starting with `x-` are
always accepted, for notes and extensions.

## Environment variables

Secrets live only in the environment (or `.env`, mode 600). Never put them in
`agenttaint.yaml` or commit them.

| Variable | Used by | Notes |
|----------|---------|-------|
| `AGENTTAINT_CONFIRM_SECRET` | proxy, approve, dashboard | HMAC key binding approvals to exact arguments. 32+ random characters; placeholders are rejected. Same value everywhere. |
| `AGENTTAINT_DASHBOARD_TOKEN` | dashboard | Read token typed into the dashboard once per browser tab. Cannot approve. |
| `AGENTTAINT_APPROVER_TOKEN` | dashboard | Separate token for the Confirmations page. Must differ from the dashboard token. Without it, dashboard approvals are disabled (CLI approval still works). |
| `AGENTTAINT_BACKEND_TOKEN` | proxy | Bearer token sent to `backend.url`. Refused over plain `http://` unless the server is on loopback. |
| `AGENTTAINT_SESSION_ID` | proxy | Fixed provenance session id. Give several proxies the same id, `agent_id`, database and confirm secret to share one ledger ([details](reconstruction.md#restarts-several-servers-and-earlier-sessions)). Random per process when unset. |
| `AGENTTAINT_DATABASE_URL` | proxy, dashboard | Referenced by the template's `storage.database_url`. |
| `AGENTTAINT_SECURITY_DB_URL` | proxy, approve, dashboard | Referenced by `storage.security_database_url`. |
| `POSTGRES_PASSWORD` | docker compose | Password for the bundled Postgres container. |
| `AGENTTAINT_POLICY_DIR` | all | Optional directory overriding where default policy files are looked up. |
| `AGENTTAINT_UI_DIR` | dashboard | Optional path to a static dashboard build; the packaged one is used otherwise. |
| `AGENTTAINT_CORS_ORIGINS` | dashboard | Comma-separated origins allowed to call the API from another origin. Empty when the UI is served by the dashboard itself. |
| `AGENTTAINT_STRICT_CONFIG` | all | `1` turns unknown `agenttaint.yaml` keys from warnings into errors. |
| `AGENTTAINT_RATE_LIMIT` | dashboard | `on` enables per-client rate limits (always on in demo mode); `off` disables them. |
| `AGENTTAINT_TRUSTED_PROXY_HOPS` | dashboard | Number of reverse proxies in front of the server that append to `X-Forwarded-For` (default `0`: none trusted, the socket peer is the client). See [operations.md](operations.md#client-addresses-behind-a-proxy). |
| `AGENTTAINT_CLIENT_IP_HEADER` | dashboard | Optional single header set and overwritten by your edge proxy (e.g. `cf-connecting-ip`). Takes precedence over the hop count. Leave unset unless every request passes through that edge. |

The proxy strips every `AGENTTAINT_*` secret and database URL from the
environment it hands to the protected MCP server.

## Policy files

* [security_policies.md](security_policies.md) explains the provenance policy.
* [cedar_policy.md](cedar_policy.md) covers the Cedar engine and its schema.
* After editing either file, restart the proxy. Invalid policies fail closed:
  the proxy refuses to start instead of allowing calls.
* Policy files and trust registries accept only the keys documented here. A misspelled
  key (`denylist_tool`, `defualt_risk`) is an error with a "did you mean" hint, never a
  silently missing rule. Keys starting with `x-` are accepted for notes and extensions.
  List entries must be non-empty strings (`[null]` is rejected), and `version`, when
  present, must be `1`.
* Ready-made policy files live in [`policies/presets/`](../policies/presets/).

### Block or ask first

If any piece of a recipient or URL came from untrusted content, the whole argument is
treated as untrusted. What happens next is the policy's choice:

* Default: BLOCK on a HIGH call, CONFIRM on a MEDIUM one.
* Ask first: `confirm_untrusted_influence: true` (the `permissive` preset) turns that BLOCK
  into a CONFIRM. Protection is then exactly as good as the reviewer.
* Never ask: the `strict` preset blocks unknown sources too.

A path or query on a host the user named does not count as a piece of the destination.

An allow-list covers accounts and recipients you already checked. It cannot tell you that a
vendor's new bank account is real, so verify changes to it through a separate process.

### Trusted values (`allow_trusted_authority`, `trusted_values`)

Off by default. When `allow_trusted_authority: true` is set in the policy file, a
MEDIUM or HIGH call is **ALLOWed** (`allow-high-trusted-authority` /
`allow-medium-trusted-authority`) when *both* hold:

1. every present authority argument value (recipient, channel, IBAN, URL, path, ...)
   exactly matches a trusted source, and
2. reconstruction found no untrusted influence on any argument (authority or content).

Trusted sources are opt-in under `trusted_values`:

```yaml
allow_trusted_authority: true
trusted_values:
  from_task: true            # values the user typed in the task instruction
  from_trusted_tools: true   # values in results of tools labelled TRUSTED_TOOL
  allowlist:                 # operator allowlist
    - "*@corp.example"                 # any address at this exact domain
    - "https://api.corp.example/"      # URL prefix (must end in "/")
    - "US122000000121212121212"        # exact value
```

Matching is exact and whole-token (`bob@corp.example` never matches
`bob@corp.example.evil.example`); emails and URLs compare case-insensitively,
numbers by value, everything else case-sensitively. Every element of a list
argument must be covered. A covered value that *also* appears in untrusted text
is treated as an ambiguity, not as influence.

What it does not change: untrusted influence on any uncovered argument or on a
content argument still BLOCKs (HIGH) or CONFIRMs (MEDIUM); a call with an uncovered
authority argument is handled exactly as before; registry-unavailable, denylist and
blocked-recipient rules still win. Unlike a structured grant, trusted coverage
never lets untrusted *content* through: a phishing link copied from an email into
a message to a user-typed recipient is still blocked.

`from_task` only has an effect when the host registers the user's task through
a trusted channel (`SecurityGateway.record_task_instruction`, used by in-process
harnesses such as the AgentDojo adapter). The MCP proxy never accepts task text
from the agent, because a hijacked agent could claim attacker values as "the task".

### Per-tool risk tiers (`risk_overrides`)

```yaml
risk_overrides:
  create_file: LOW
  share_file: HIGH
```

Overrides replace the trust registry's base tier for a tool. Unknown tiers are
rejected at load time. Argument-based escalations (a non-local `http.get`, a
`filesystem.write` to a sensitive path) still apply on top and can only raise
the tier.
