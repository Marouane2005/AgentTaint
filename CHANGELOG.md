# Changelog

All notable changes to AgentTaint. Versions follow semantic versioning.

## Unreleased

### Added
- `backend.url`: the proxy can protect a remote streamable HTTP MCP server.
  `AGENTTAINT_BACKEND_TOKEN` is its bearer token, refused over plain HTTP outside
  loopback.
- Proxies that share a database, agent id, confirm secret and
  `AGENTTAINT_SESSION_ID` share one ledger, so a value read through one server is
  recognised by another and after a restart. `agenttaint proxy` now honours
  `AGENTTAINT_SESSION_ID`; it was ignored before.
- MCP servers and in-process callers can declare source, chunk, revision and trust
  label for a result. A label can lower trust, never raise it.
- Decision events carry `arguments` (hash, sources and transformations per
  argument), `policy_version` and `confirmation`. Existing keys are unchanged.
- [docs/framework_integration.md](docs/framework_integration.md) and
  `docs/examples/guarded_tools.py` for smolagents and Semantic Kernel.
- Benchmark reports show the ALLOW / CONFIRM / BLOCK split, intervention precision
  and recall, source coverage and safe completion.

### Changed
- Approvers see the exact destination in the CLI and dashboard. The rule and
  redacted arguments are folded in the dashboard.
- An OpenTelemetry decision span has status ERROR for BLOCK and is typed as a
  guardrail for Langfuse. Its reason no longer contains argument values or
  excerpts. The audit log and JSON log still have the redacted ones.
- A reason for an UNKNOWN value says that no recorded source matched and that
  this does not show the value is safe.
- The public demo can be shown in a frame on merryshipmas.com and its
  subdomains (including app.merryshipmas.com), and on its own address. Other
  sites still cannot frame it. Self-hosted installs are unchanged: they still
  refuse to be framed.
- The public demo's home page is a short loading screen, then the live
  with/without comparison. It is small, so it shows up as soon as the free
  server answers instead of staying blank while the full page arrives.
- The keep-warm ping is scheduled every five minutes and waits long enough for a
  sleeping free instance to finish starting. GitHub skips most scheduled runs, so
  an external uptime monitor is still needed to avoid cold starts.
- The provenance graph legend and node labels stay light on the dark graph,
  including when the rest of the page uses a light theme. The graph fits its
  nodes in the view and centers them, instead of leaving them piled in a corner.

### Security
- Destinations hidden by zero-width characters, nested percent-encoding, base64 or
  hex are traced to the text that carried them.
- Bank account, IBAN, beneficiary, payee, sort code, routing number, BIC and wallet
  arguments are treated as destinations. A call that takes one from untrusted text
  is now blocked or held where it could be allowed before.
- `agenttaint.preview` no longer returns the matched evidence or the detailed reason
  to the agent. The keys are still there, empty. People still see both in the audit
  log and the approval screen.
- An approval also covers the contents of local files the call names. Replacing the
  file while the approval waits makes it invalid.
- Partial control of a destination argument. An email or URL built from a trusted
  piece and an untrusted piece (f-string, concatenation, `urljoin`, a forward, a
  webhook) was not traced to the tool result when only the host, domain, mailbox,
  scheme, userinfo, or port came from that result. HIGH sinks then returned
  `confirm-unknown-high-risk`. A non-local `http.get` (MEDIUM) whose host was
  swapped and whose path came from the user was `allow-medium`.
- The reconstruction engine now treats that destination piece as inferred
  untrusted influence when it appears in tool output and not in text the gateway
  recorded from the user or a TRUSTED_TOOL result. On the default policy that is
  BLOCK for HIGH and CONFIRM for MEDIUM. A path or query on a host the user
  named stays ALLOW for that MEDIUM case. Whole URLs that already appeared in the
  tool result were already BLOCK; those cases are unchanged.
- Covered in `tests/unit/test_partial_control.py`: percent-encoding, IDNA,
  case, spaces around dots, a trailing DNS dot, a domain split across tool
  results, and a redirect target carried only as a host. Still not covered:
  space-separated single-character splits, a bare port number with no `port`
  or `:`, and the word "dot" when no other piece of the value is trusted.
  A domain taken from a different address in untrusted mail is influence
  (`carol@corp.example` is blocked when the inbox has `bob@corp.example` and
  this agent was not told that domain). Details:
  [docs/reconstruction.md](docs/reconstruction.md),
  [docs/limitations.md](docs/limitations.md).
- The same check now also covers Cc, Bcc, Reply-To, calendar attendees,
  auto-forward and filter rules, OAuth `redirect_uri`, webhook callbacks, git
  remotes (`ssh://` and `git@host:path`), a quoted extra label on a trusted
  parent domain, a lookalike host written in the tool result, and a redirect
  chain three levels deep. A host hidden as base64, hex, a reversed dotted
  token, or quoted characters joined by `+` is traced. Space-separated single
  letters are still not: ordinary prose would spell a host. An unquoted word
  in front of a trusted parent is not treated as a subdomain takeover. A
  homoglyph that was never written down, only visually similar to a trusted
  name, is not inferred.

## 1.0.2 — 2026-12-10

### Added
- `server.json` for the official MCP Registry (`io.github.Marouane2005/agenttaint`),
  pointing at the `agenttaint` package on PyPI. It runs `proxy` over stdio.
- The PyPI release workflow publishes that file with `mcp-publisher` after the
  packages are on PyPI, using GitHub OIDC. No new secret.

### Changed
- README: Glama badge, demo and challenge links under the introduction, the
  published GHCR tags, and the MCP Registry name comment
  (`mcp-name: io.github.Marouane2005/agenttaint`). That comment is in the
  `agenttaint` package README, which setuptools copies into the PyPI
  description. Benchmark caveats sit below the 60-second demo.

## 1.0.1 — 2026-12-09

### Changed: AgentTaint Pro is no longer part of this repository
- The free edition has no dependency on any Pro package. `agenttaint-pro` was removed from
  the dependencies of `agenttaint` and `agenttaint-api`, and nothing in the public packages
  imports it. Free behaviour is unchanged; see [docs/editions.md](docs/editions.md).
- Removed from the public packages: the Pro routes (`/api/v1/pro/*`, which now answer 404),
  the license gate, the Paddle billing and license-claim routes (`/api/v1/billing/*`), the
  `agenttaint license` command, the `packages/pro` license package and the Pro dashboard
  pages. None of these were in a PyPI release.
- New: `GET /api/v1/capabilities` reports the edition and the features a server offers; the
  dashboard builds its menu from it. `GET /api/v1/license` remains for older dashboards and
  always reports the free edition.
- New: an explicit plugin mechanism (`AGENTTAINT_PLUGINS`). It is off by default, accepts
  only known plugin ids, checks that the installed package really provides the module before
  running any of its code, and never runs inside the MCP proxy.
- Checkout on the pricing page now also requires `NEXT_PUBLIC_LICENSE_SERVER_URL`; the
  public demo no longer runs billing.
- Licensing note: the Pro code that was in this repository between 2026-12-06 and this
  change was published under Apache-2.0, and those copies stay under that licence. AgentTaint
  Pro is now developed and distributed separately under a commercial licence.

### Security
- Policy files and trust registries now reject unknown keys, with a "did you mean" hint
  (for example `denylist_tool` or `defualt_risk`). Before, a misspelled rule was silently
  ignored and the proxy started without it. Keys starting with `x-` are accepted for notes
  and extensions. List entries must be non-empty strings: `denylist_tools: [null]` used to
  become the tool name `"None"` and is now an error. A `version` other than `1` is rejected.
- `agenttaint.yaml` reports unknown keys (such as `polcy:`, which dropped the policy file
  silently) as warnings on stderr and as failed `agenttaint doctor` checks.
  `AGENTTAINT_STRICT_CONFIG=1` makes them errors; a later release will make that the default.
- Rate limiting no longer trusts client-supplied `X-Forwarded-For`, `CF-Connecting-IP` or
  `True-Client-IP` headers, which let one client rotate addresses past the per-client limits.
  By default the socket peer is the client. Behind reverse proxies set
  `AGENTTAINT_TRUSTED_PROXY_HOPS` to their number (the public demo uses `1`), or name one
  edge-set header with `AGENTTAINT_CLIENT_IP_HEADER`. See
  [docs/operations.md](docs/operations.md#client-addresses-behind-a-proxy).

### Upgrade notes
- A custom policy file or trust registry with a misspelled or unsupported key now stops the
  proxy at startup (fail closed). Run `agenttaint doctor` before upgrading; fix the key it
  names, or rename it with an `x-` prefix if it is a note. Files written by `agenttaint init`
  in 1.0.0 and the shipped presets load unchanged.
- If you enabled rate limiting (`AGENTTAINT_RATE_LIMIT=on`) behind a reverse proxy, set
  `AGENTTAINT_TRUSTED_PROXY_HOPS`; otherwise all clients share the proxy's address and one
  per-client budget.

### Added
- PyPI long description for the `agenttaint` package: the project summary, the
  held-out comparison, the demo GIF (absolute URL) and the 1.0.1 quickstart.
  Project links: Homepage, Source, Documentation, Issues, Changelog, Demo.
- Waitlist signup accepts an optional "What are you protecting?" answer, stored
  with the email and shown in the admin list and CSV. Existing databases gain
  the column on startup.
- `GET /healthz`: a lightweight liveness check for an external uptime ping.
  Render's deploy health check stays `GET /api/v1/health`.
- Public demo page `/challenge/`: visitors try to get a mocked `email.send` to
  an address they did not type through the real gateway. Mock tools only.
- GitHub issue templates, a code of conduct, and draft good-first-issue notes
  under `docs/good-first-issues/` (not opened as issues).
- Social preview image at `docs/media/social-preview.png` (1280×640).
- `agenttaint proxy --transport http` serves the same protocol proxy over
  streamable HTTP (`/mcp`) and SSE (`/sse`) so a Dify workflow can connect.
  The downstream server stays stdio. A non-loopback bind requires
  `AGENTTAINT_HTTP_TOKEN`. See [docs/dify.md](docs/dify.md).
- Scheduled workflow `.github/workflows/demo-keepalive.yml` GETs the public
  demo's `/healthz` every 10 minutes so the free Render service is less likely
  to sleep. It does not deploy anything.

- Trusted-value coverage (opt-in, `allow_trusted_authority` + `trusted_values` in the policy
  file): an authority argument whose exact value comes from the user's task, a TRUSTED_TOOL
  result or an operator allowlist no longer forces CONFIRM when no untrusted influence is
  found. New Cedar rules `allow-high-trusted-authority` and `allow-medium-trusted-authority`,
  new fact `authority_trusted` and flag `cfg_allow_trusted_authority`, mirrored in the
  Python reference (parity now 589,824 cases).
- `risk_overrides` in the policy file: tunable per-tool base risk tiers (escalations still
  apply on top).
- `policies/presets/balanced.yaml`.
- `scripts/run_agentdojo_replay.py`: deterministic, model-free AgentDojo evaluation that
  replays ground-truth tool calls (and a fully hijacked agent for attacked runs) and
  breaks non-ALLOW decisions down per tool and per policy rule.

- Multi-span reconstruction: a new assembly channel rebuilds emails, URLs and IBAN-like
  identifiers from whole untrusted tokens within or across the session's tool results, and
  records every contributing span in `ArgumentEvidence.assembled_from_span_ids`.
- Held-out `multispan` benchmark split (10 split-destination attacks, 4 benign hard
  negatives). Recall 0.056 -> 0.722, precision 1.000 before and after.

- Explainable decisions: every BLOCK and CONFIRM carries a short reason naming the argument,
  the untrusted span it traced to (id, origin, source tool), the evidence and the policy
  rule, plus a structured `reasons` list. Shown by `agenttaint log --why`, the
  `agenttaint approve` prompt and the dashboard's Audit, Activity and Confirmations pages;
  stored in a new `tool_call_decision_details` table. Not sent back to the agent.

- `agenttaint demo`: a self-contained run (no client, Node or API key) where an injected
  email tries to redirect a send and is blocked, with the reason. `--preset` picks a policy.
- Policy presets `strict`, `balanced` and `permissive` in `policies/presets/` (shipped in
  the wheel) and `agenttaint init --preset <name>`; measured on the AgentDojo replay subset.
- `agenttaint init` writes ready client configs to `clients/` (Claude Desktop, Cursor,
  Claude Code).
- Release workflow publishes the Docker image to `ghcr.io/<owner>/agenttaint` (amd64 and
  arm64) after a smoke test that runs the demo; CI runs the demo from the wheels and the
  image.
- README: 60-second quickstart with a demo GIF generated from the real CLI output
  (`scripts/make_demo_gif.py`).

- Observability: `observability.json_log` writes one structured JSON event per decision
  (`agenttaint.decision.v1`) to stderr or a file; `observability.otel` exports decisions as
  OpenTelemetry spans and metrics over OTLP/HTTP (`agenttaint[otel]` extra); observers never
  affect enforcement. `agenttaint log --json` prints the same events from the audit database.
- `agenttaint report` summarizes decisions by outcome, tool, rule, traced argument and
  source, with latency percentiles and recent reasons; filters `--session`, `--agent`,
  `--since`; text, Markdown or JSON output.
- Decisions record their session id (`ToolCallDecision.session_id`), stored with the reasons
  in `tool_call_decision_details`; `AuditStore.query_decisions` filters by session, agent and
  time.
- Product site (`/product`): rewritten around the changes above, with a quickstart whose code
  blocks have copy buttons, the `agenttaint demo` recording, a comparison with allowlist
  firewalls, the committed DeepSeek-V4.1-Flash AgentDojo results, GitHub and PyPI links, a
  light theme (system preference or toggle) and a skip link.

### Fixed
- Client configs generated under `uvx agenttaint` pointed into uv's temporary cache
  (`~/.cache/uv/archive-v0/...`) and broke after `uv cache clean`; they now call
  `uvx agenttaint@<version>`.
- AgentDojo adapter, `approve` mode: the simulated reviewer now passes the approval token
  on retry. Since the 1.0.0 confirmation hardening, approved retries were rejected as
  `confirmation-invalid`, so `approve` behaved like `strict`.
- Risk classifier: the non-local `http.get` escalation could lower a tool configured as
  HIGH to MEDIUM; escalations now only raise the tier.

## 1.0.0 — 2026-11-25

### Security
- Reconstruction: semantic similarity alone can no longer promote emails, URLs, file paths
  or shell commands to INFERRED; it needs weak structural/domain overlap or explicit
  session context. Lists and nested values are now reconstructed leaf by leaf.
- Proxy: `session_id` is bound to the connection (caller-supplied values are rejected);
  malformed `_agenttaint` metadata is rejected instead of silently dropped; declared parent
  spans are verified against the registry and calling agent; declared lineage and
  caller-supplied candidates can no longer switch off session-wide reconstruction; the
  reconstruction corpus is isolated per agent/session; `agenttaint.*` tool names cannot be
  shadowed by a backend; `agenttaint.preview` is read-only.
- Confirmations: `approval_token` is now required to execute an approved call (the gateway
  no longer reads it from the stored record). `agenttaint approve` and the approve API
  response show it to the approver. Retried calls reuse their pending confirmation and each
  agent has a pending-confirmation cap. Approvals are released if the request is cancelled
  before the backend call.
- Grants: authority arguments now include `cc`, `bcc`, `cwd`, `args`, `uri`, `target`,
  `recipients`, `endpoint`; list values need a grant per element; paths and commands are
  compared case-sensitively.
- Cedar/Python policy ids are unique: `allow-user-authorized-authority` is split into
  `allow-high-user-authorized-authority` and `allow-medium-user-authorized-authority`, and
  `allow-low-medium` into `allow-medium` and `allow-low`.

- Proxy: policy evaluation, labelling and audit run on worker threads, so a slow
  evaluation (embeddings, database) no longer stalls the event loop; gateway decisions are
  serialised so concurrent replays of a single-use approval execute at most once.
- Audit: an ALLOW is written to the audit log before the call is forwarded and updated with
  the outcome (write-ahead), so a crash or cancellation mid-call still leaves a record.
- Reconstruction: declared lineage is additional evidence, never a bypass. Reconstruction
  runs for every MEDIUM/HIGH call in every gateway mode and the session corpus is always
  included; a reconstruction miss on an argument whose lineage was declared no longer
  downgrades it to UNKNOWN.
- Reconstruction: addresses spelled out in prose ("alice at evil dot com") are matched
  (MODERATE support) only when both the local part and the spelled domain appear in order.
- Confirmation request check-and-insert is atomic (no cap overshoot or duplicate requests
  under concurrency).

### Fixed
- Benchmark runner no longer monkey-patches the gateway's private evidence method; the
  ablation is an explicit `reconstruction_ablation` gateway field and the benchmark now
  exercises the same evidence path as the proxy.

### Changed
- Relicensed the project under the Apache License 2.0 across package metadata, READMEs,
  quickstart, build scripts, and the product/legal site pages (any paid offering is
  optional hosted support, not a commercial license for the code).
- New CLI commands `connect`, `doctor` and `log`; color-coded decisions; actionable errors.
- Dashboard: friendly API-unavailable errors, loading/empty states, live-refreshing
  confirmations queue that shows the single-use approval token once, clearer provenance
  flow explanation.

## 1.0.0-pre — 2026-11-18

Pre-release build prior to Apache-2.0 open-source relicensing.

### Added
- `agenttaint` command (`pip install agenttaint`): `init`, `proxy --config`,
  `approve`, `dashboard`, `version`.
- `agenttaint.yaml` configuration with `${ENV}` placeholders and a sibling
  `.env` (created with mode 600, values never printed); `init --rotate` rotates
  the confirmation secret and dashboard/approver tokens.
- Production `Dockerfile` (non-root, read-only root, healthcheck) and
  `docker-compose.yml` with Postgres, the control plane and an on-demand stdio
  proxy; all secrets required from the environment.
- Dashboard served by the control plane itself from a static build, with a
  per-tab dashboard-token prompt when API auth is required.
- The dashboard reads the proxy's database (`AGENTTAINT_DATABASE_URL`) and shows
  live decisions; demo seeding is refused in that mode.
- Default policy and trust registry shipped inside `agenttaint-core`, so wheel
  installs work without a source checkout.
- Release bundle script (`scripts/build_release.sh`), quickstart, configuration
  reference and operations guide.

- Public demo mode (`AGENTTAINT_DEMO_MODE=1`): runnable synthetic scenarios
  (undefended vs AgentTaint), approvals and session resets locked, per-client
  and global rate limits; product site with pricing, limitations, terms,
  privacy and refund pages; Pro waitlist stored in the database with a
  token-protected admin view; Paddle overlay checkout when
  `PADDLE_CLIENT_TOKEN` is set.
- Console overview moved to `/overview`.

### Changed
- All packages versioned 1.0.0. The source workspace project is now
  `agenttaint-workspace`; the name `agenttaint` belongs to the CLI distribution.
- License changed to the AgentTaint Commercial License (see `LICENSE`).
- The proxy also strips `AGENTTAINT_APPROVER_TOKEN` and `AGENTTAINT_ADMIN_TOKEN`
  from the protected server's environment.
- Development compose file moved to `deploy/docker-compose.dev.yml`.

### Included from the research milestones (M1–M15)
- Provenance registry with KNOWN / INFERRED / UNKNOWN / PARTIAL evidence;
  inferred links are never promoted to known.
- Cedar-backed provenance policy (ALLOW / CONFIRM / BLOCK), failing closed.
- Out-of-band, argument-bound, single-use confirmations.
- Reconstruction signals for broken lineage (fixture and optional BGE embedder).
- Dockerized shell sandbox, Postgres persistence, multi-process MCP proxy.
- Synthetic benchmark suite and a sampled AgentDojo run with a real model; see
  `docs/technical_report.md` and `docs/limitations.md` for what these do and do
  not show.
