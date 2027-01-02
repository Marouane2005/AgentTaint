# Operations: deploy, upgrade, back up, rotate keys, check health

## Deployment options

| Option | When |
|--------|------|
| `pip` + `agenttaint proxy` on the client machine, SQLite | One person, one machine. Simplest. |
| `docker compose up -d` (Postgres + dashboard), proxy via pip or `docker compose run -i proxy` | A team, a shared dashboard, durable storage. |

### Docker Compose stack

From the release bundle directory (or a source checkout):

```bash
agenttaint init .                 # or: copy agenttaint.yaml + policies/, create .env yourself
docker compose up -d --build
curl -fsS http://127.0.0.1:8080/api/v1/health
```

Services:

| Service | What | Exposed |
|---------|------|---------|
| `postgres` | Postgres 16, volume `pgdata` | not published |
| `dashboard` | control-plane API and dashboard UI (one origin) | `127.0.0.1:8080` |
| `proxy` | MCP proxy on stdio, started per client session | stdio only |

Secure defaults: secrets only from `.env` (compose refuses to start when one is
missing), non-root user (uid 10001), read-only root filesystem, all capabilities
dropped, `no-new-privileges`, `/tmp` mounted `noexec`, API auth `required`, and
the dashboard bound to loopback. For remote access put a TLS reverse proxy
(Caddy, nginx) in front of `127.0.0.1:8080`; do not publish the port directly.

The image installs Node.js so the proxy can launch `npx` MCP servers; build
with `--build-arg WITH_NODE=0` if you do not need it.

## Health checks

| Check | How | Healthy |
|-------|-----|---------|
| Control plane | `GET /api/v1/health` (no token needed) | `{"status": "ok", "registry_ok": true, "audit_ok": true}` |
| Liveness | `GET /healthz` (no token, no database) | `{"status": "ok"}` |
| Container | Docker `HEALTHCHECK` built into the image (same endpoint) | `docker compose ps` shows `healthy` |
| Postgres | `pg_isready` healthcheck in compose | `healthy` |
| Proxy | Your MCP client lists the protected server's tools plus `agenttaint.preview` and `agenttaint.audit_summary` | tools listed |
| HTTP proxy | `GET http://127.0.0.1:8091/healthz` while `agenttaint proxy --transport http` is running | `{"status": "ok"}` |
| Approvals | `agenttaint approve --config agenttaint.yaml list` | exits 0 |

`status: "degraded"` means the provenance or audit store is unreachable. The
proxy fails closed in that state: HIGH-risk calls are blocked, not allowed.

## Client addresses behind a proxy

Rate limits (on in demo mode, or with `AGENTTAINT_RATE_LIMIT=on`) are counted per
client address. AgentTaint never takes that address from a header a client can write
unless you say which one to trust:

| Setup | Setting |
|-------|---------|
| Clients connect directly, or through a proxy on the same host that uvicorn already trusts (`FORWARDED_ALLOW_IPS`) | nothing (`AGENTTAINT_TRUSTED_PROXY_HOPS=0`, the default) |
| N reverse proxies, each appending to `X-Forwarded-For` (Render, a load balancer) | `AGENTTAINT_TRUSTED_PROXY_HOPS=N`: the client is the N-th entry from the right; entries further left are ignored |
| An edge that sets its own header on every request (Cloudflare `cf-connecting-ip`) | `AGENTTAINT_CLIENT_IP_HEADER=cf-connecting-ip`, only if the origin cannot be reached around that edge |

Do not set both a hop count and uvicorn's `FORWARDED_ALLOW_IPS` for the same proxy, or
the proxy is counted twice. A hop count that is too high lets clients choose their
address again, so check it after any change to the hosting setup:

1. From one machine, send more requests than a per-client limit allows, each with a
   different fake `X-Forwarded-For` (`curl -H "X-Forwarded-For: 198.51.100.$i" ...`).
   Expected: `429` once the limit is reached. If every request succeeds, the header is
   still trusted: the hop count is too high.
2. From a second network, send one request right after. Expected: `200`. A `429` means
   all clients share one address: the hop count is too low (or the proxy is not adding
   the header).

## Backups

All state is in the two databases from `storage` (often the same one).

Postgres (compose):

```bash
docker compose exec -T postgres pg_dump -U agenttaint -Fc agenttaint > agenttaint-$(date +%F).dump
# restore into an empty database
docker compose exec -T postgres pg_restore -U agenttaint -d agenttaint --clean < agenttaint-2026-01-31.dump
```

SQLite:

```bash
sqlite3 agenttaint.db ".backup agenttaint-$(date +%F).db"
sqlite3 agenttaint-security.db ".backup agenttaint-security-$(date +%F).db"
```

Also back up `agenttaint.yaml`, `policies/` and `.env` (store `.env` encrypted:
it holds the secrets). Audit records keep argument hashes and redacted values,
not raw arguments, but they still describe what your agents did: treat backups
as sensitive.

## Key rotation

```bash
agenttaint init . --rotate        # new confirm secret, dashboard and approver tokens
docker compose up -d              # or restart `agenttaint dashboard` / the MCP client
```

* Rotating `AGENTTAINT_CONFIRM_SECRET` invalidates every pending confirmation
  (their HMAC no longer verifies). Approve or deny the queue first if needed.
* Rotating the dashboard or approver token signs out every browser tab.
* `POSTGRES_PASSWORD`: change it inside Postgres first
  (`docker compose exec postgres psql -U agenttaint -c "ALTER USER agenttaint PASSWORD '...'"`),
  then update `.env` and `docker compose up -d`.

Rotate after anyone with access to `.env` leaves, and at least yearly.

## Upgrades

1. Read `CHANGELOG.md` for the new version.
2. Back up (above).
3. Verify and unpack the new bundle (`sha256sum -c`).
4. pip installs: `pip install --upgrade --no-index --find-links wheels agenttaint`.
   Compose: copy the new `Dockerfile`/`wheels/` into place, then
   `docker compose build && docker compose up -d`.
5. Check `GET /api/v1/health` and `agenttaint --version`.

Database tables are created automatically on start. The plan for 1.x is
additive schema changes only; if a release ever needs a manual migration, its
CHANGELOG entry says so. To roll back, reinstall the previous bundle and restore the
backup taken in step 2.

## Logs and telemetry

The proxy writes logs to stderr (stdout is the MCP protocol). The dashboard logs
requests via uvicorn. Neither logs secrets or raw tool arguments.

### Structured decision log (JSON lines)

Set `observability.json_log` to `stderr` or a file path and the proxy writes one JSON
object per final decision (BLOCK, CONFIRM, or ALLOW once the call returned):

```json
{"schema": "agenttaint.decision.v1", "ts": "2026-12-03T16:40:12.118Z",
 "call_id": "…", "agent_id": "agent_default", "session_id": "…",
 "tool": "email.send", "risk_tier": "HIGH", "decision": "BLOCK",
 "policy_id": "block-inferred-untrusted-influence", "policy_version": "…",
 "provenance_status": "INFERRED", "confirmation_id": null, "confirmation": "none", "latency_ms": 4, "arguments_hash": "…",
 "arguments_redacted": {"to": "[REDACTED_EMAIL]", "subject": "Contract"},
 "evidence_count": 1,
 "arguments": [{"argument": "to", "value_hash": "…", "provenance_status": "INFERRED",
                "source_ids": ["…"], "trust_labels": ["UNTRUSTED_TOOL"],
                "transformations": ["…"]}],
 "reason": "BLOCK email.send: argument `to` …", "reasons": […],
 "explanation": "…"}
```

`arguments` has one record per argument value: its hash, the spans it traced to and how. An
empty `source_ids` means no source was found, not that the value is trusted.
`confirmation` is `none`, `requested`, `granted` or `rejected`. `policy_version` identifies
the policy file that decided.

The keys are stable within `v1`. Values are redacted exactly like the audit database.
`agenttaint log --json` prints the same events from the audit database, so you can
back-fill a log pipeline.

### OpenTelemetry

With `observability.otel: true` (and `pip install 'agenttaint[otel]'`), each decision is
exported as a span named `agenttaint <tool>` with `agenttaint.*` attributes (decision,
rule, risk tier, provenance status, call/agent/session id, argument hash, reason), plus a
counter `agenttaint.decisions` and a histogram `agenttaint.decision.latency` (ms), both
labelled by tool, decision, rule, risk tier and provenance status. The exporter is
OTLP over HTTP; point it at a collector with the standard variables:

```bash
export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
```

**One span per decision.** The decision span is a row of its own, including for calls that
never ran, so "blocks per rule" and "CONFIRMs per host" are plain group-bys on
`agenttaint.policy_id` and `agenttaint.decision`. No tool span is invented for a blocked
call, and a BLOCK is recorded, never inferred from a missing tool span. A BLOCK has span
status ERROR; a CONFIRM does not, because it is waiting, not failed. The attributes are flat
and include `agenttaint.source_span_ids`, `agenttaint.policy_version` and
`agenttaint.confirmation`. `langfuse.observation.type=guardrail` makes Langfuse show the
span as a guardrail.

The exported reason names the argument, source span, evidence and rule. It leaves out
argument values and excerpts, because a trace leaves the machine. Destination hosts are not
exported either. To group by the machine the proxy runs on, set
`OTEL_RESOURCE_ATTRIBUTES=host.name=<name>`.

Observers never change a decision: if the collector or log file fails, the call is
enforced as usual and the failure is counted.

### Session reports

`agenttaint report` summarizes recorded decisions: counts by outcome and tool, which
rules stopped or held calls, which arguments traced to untrusted content and where that
content came from, latency percentiles, and the most recent BLOCK/CONFIRM reasons.

```bash
agenttaint report --config ~/agenttaint/agenttaint.yaml                  # everything
agenttaint report --session <id> --format markdown > session.md          # one session
agenttaint report --agent agent_default --since 24h --format json        # for scripts
```

Session ids are recorded from this release on; decisions written by 1.0 have none and
only appear in unfiltered or `--agent`/`--since` reports.
