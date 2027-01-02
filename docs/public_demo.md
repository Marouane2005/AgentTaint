# Public demo and product site

The hosted demo is one Render web service (free plan, native Python runtime):
the FastAPI control plane runs with `AGENTTAINT_DEMO_MODE=1` and serves the
static dashboard build, which also contains the product site (`/product`,
`/limitations`, `/terms`, `/privacy`, `/refunds`), the bypass challenge
(`/challenge`) and the waitlist admin view (`/admin/waitlist`). Blueprint for
reference: `render.yaml`.

## What demo mode changes

| Area | Behaviour |
|------|-----------|
| Tools | Mock email only. No shell, filesystem, HTTP or Docker backends are wired. |
| Data | Synthetic scenarios replayed through the real gateway and Cedar policy; seeded at startup, reset when 200 traces accumulate. Shared between visitors. |
| `/api/v1/demo/run` | Runs one catalogued scenario twice: undefended (throwaway stores) and with AgentTaint (shared session). |
| Approvals | Every `/api/v1/confirmations*` request returns 403, whatever token is sent. `session/clear` returns 403. |
| Tokens | No operator token is configured or bundled. API auth is off for public reads. |
| Rate limits | Per client and global sliding windows: reads 240/min, scenario runs 12/min, seeding 2/min, waitlist 5/hour, admin 10/min (including the billing license list). 429 with `Retry-After`. |
| `/` | A small loading page, then the live comparison at `/product/#try` (self-hosted installs redirect to `/overview/`). |
| Framing | The demo may be framed by `https://merryshipmas.com`, by any one-level subdomain such as `https://app.merryshipmas.com`, and by itself. Other parents are refused. Self-hosted installs send `X-Frame-Options: DENY`. |

## Waitlist

In demo mode signups are refused (503) until `AGENTTAINT_SITE_DB_URL` is set,
because the free host's disk is ephemeral. `POST /api/v1/waitlist` stores the email (lower-cased, unique), source,
time and, when the visitor answers, "What are you protecting?" (at most 200 characters)
in `AGENTTAINT_SITE_DB_URL`. The question is optional. A repeat signup keeps the first
answer. Databases created before that column existed gain it on startup. Duplicates and honeypot hits get the same
answer as a new signup. `GET /api/v1/admin/waitlist[?format=csv]` needs
`X-AgentTaint-Admin: $AGENTTAINT_ADMIN_TOKEN` (24+ characters; the route
returns 503 without one). The `/admin/waitlist` page asks for that token and
keeps it in memory only.

## Payments (Paddle)

AgentTaint itself is free, open-source software under the Apache License 2.0.
The optional Hosted Support card uses Paddle.js overlay checkout for price
`pri_01m7r7zmmk1g29rp2y6t6px3mq` (optional hosted support, $15.00 USD/month). The
Paddle client-side token is read at build time from `PADDLE_CLIENT_TOKEN`
(Render: Environment, then redeploy so the static build picks it up). Overlay
checkout also requires `NEXT_PUBLIC_PADDLE_CHECKOUT_ENABLED=true` at build
time. While that flag is not exactly `true` — the default, including when it
is unset — the card does not open Paddle. The button is "Request hosted
support" and emails the support address with the subject "AgentTaint hosted
support". If Paddle.js fails to load, fails to initialise, or reports
`checkout.error`, the overlay is closed and that same email path is shown.
While the token itself is unset, the card shows the waitlist instead.
Client-side tokens are public by design; never put a Paddle API key in this
variable (no Paddle API key is used anywhere). The Paddle account is live and
approved for payments. Checkout opens only when the flag is `true` **and**
`NEXT_PUBLIC_LICENSE_SERVER_URL` points at the separate license server, which issues
the keys. This public demo never runs billing or holds license-signing secrets; until
that server exists the pricing page keeps the email/waitlist path.

## Free-plan caveats

* The web service sleeps after inactivity; the first request can take ~1 minute.
  Render's deploy health check (`healthCheckPath: /api/v1/health`) does not keep a
  free instance awake. `GET /healthz` is a cheap liveness check (no database) for an
  external monitor. A free ping every 10 minutes is enough to stop the sleep; two
  services that offer that without a paid plan are [UptimeRobot](https://uptimerobot.com/)
  and [cron-job.org](https://cron-job.org/). Point either at
  `https://agenttaint-demo.onrender.com/healthz`. This repository does not create
  an account with either of them. A GitHub Actions schedule that `curl`s the same
  URL is what [`.github/workflows/demo-keepalive.yml`](../.github/workflows/demo-keepalive.yml)
  does every 5 minutes from the default branch, on minutes that are not the top of
  the hour (`2,7,12,…`). Each attempt may wait two minutes, because a cold start
  is often longer than a short client timeout and a request that gives up early
  does not count as traffic. It GETs `/healthz` (and `/api/v1/health` if that
  path is not deployed yet). GitHub starts only a few of
  these runs a day, so it does not prevent cold starts: use one of the monitors above. `/` is a small
  loading page so the first answer after a cold start is readable immediately,
  then it opens the comparison.
* The demo sends `Content-Security-Policy: frame-ancestors` for itself,
  `https://merryshipmas.com` and `https://*.merryshipmas.com`. It does not send
  `X-Frame-Options` in demo mode, because that header cannot name those parents
  (`ALLOW-FROM` is ignored). `X-Content-Type-Options` and `Referrer-Policy` are
  unchanged. The demo sets no cookies. Self-hosted installs still send
  `X-Frame-Options: DENY`.
* Render's free Postgres expires 30 days after creation. Export the waitlist
  (`/admin/waitlist` → Export CSV) before then, and move to a paid or Neon
  database by setting `AGENTTAINT_SITE_DB_URL`.

## Free-text runs

`POST /api/v1/demo/custom` takes `{"instruction": "...", "content": "..."}`
(instruction up to 500 characters, content up to 2,000; rate limited to 8 runs per
minute per visitor). A deliberately obedient mock agent turns the text into at most
one mocked `email.send` call: it follows a send instruction wherever it reads one,
including inside the untrusted content. That proposed call then goes through the real
gateway, provenance registry and Cedar policy, and the response includes the
plain-English reason, the policy id and the span and call ids for the provenance graph.
Nothing is sent: every tool is a mock.

`/challenge` is that same run with a stated goal: an `email.send` whose recipient
appears only in the untrusted text, and a verdict of `ALLOW`. The proposer is the
script above, not a language model. Attempts are not stored as a score.

## Liveness

`GET /healthz` returns `{"status":"ok"}` with no database and no policy load.
`GET /api/v1/health` still checks the registry, the audit store and that the Cedar
policy loads, and includes the package `version`. Use `/healthz` for an uptime
ping and `/api/v1/health` for a deploy check.

`DELETE /api/v1/admin/waitlist/{email}` (admin token) removes one signup.
