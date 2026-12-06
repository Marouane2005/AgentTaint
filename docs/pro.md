# AgentTaint Pro

AgentTaint stays free and fully functional: proxy, policies, enforcement,
approvals, the local dashboard and the audit store. Pro ($15/month per
workspace, sold through Paddle as merchant of record) adds team features on top.
The Paddle seller account is live and approved for payments. Checkout stays off
until `NEXT_PUBLIC_PADDLE_CHECKOUT_ENABLED=true` is set (see "Paddle setup" for the
switch-on steps); until then the site shows a waitlist.

**Nothing that enforces policy is gated.** A missing, expired or revoked license
only locks the Pro routes below. It can never weaken a decision.

| Feature | What it adds | Routes |
|---------|--------------|--------|
| `history` | Filter all decisions (tool, verdict, risk, time range, free text), cursor paging, CSV/JSON export | `GET /api/v1/pro/history`, `GET /api/v1/pro/history/export` |
| `policies` | Upload policy versions with validation, version history with diffs and notes, record an active version, roll back | `GET/POST /api/v1/pro/policies`, `GET /api/v1/pro/policies/{name}/versions`, `POST /api/v1/pro/policies/{name}/activate/{version}` |
| `reports` | Weekly/monthly report: decisions by verdict, top risky tools, untrusted-influence trend by day, policy changes; Markdown/CSV download | `GET /api/v1/pro/reports` |
| `support` | Priority email support (no route) | - |

Gated routes answer `402 {"error": "pro_required", "feature": "<name>"}` without
a valid license for that feature.

## How keys work (offline)

A key looks like `ATP1.<base64url payload>.<base64url Ed25519 signature>`. The
payload carries `lid` (license id), `sub` (Paddle customer id), `plan`, `seats`,
`features`, `iat` and `exp`. The client verifies the signature with an Ed25519
public key built into `agenttaint-pro` and checks `exp` against the local clock.
It never calls a server to do so, so air-gapped installs work.

- **Expiry.** `exp` is the subscription's `next_billed_at` plus 14 days of grace
  (45 days from now if Paddle sent no date). Each paid renewal
  (`transaction.completed`) pushes `exp` out again on the server.
- **Getting the renewed key.** Run `agenttaint license refresh` (needs
  `AGENTTAINT_LICENSE_SERVER`), or copy a new key from the buyer's claim page.
  Without a refresh the key you hold simply expires at its `exp`.
- **Cancel or pause.** The server marks the license revoked and stops renewing it.
  A key you already hold keeps working until its own `exp`; nothing can recall it
  earlier because verification is offline. `refresh` returns 410 once revoked.
- **Past due.** A `past_due` subscription keeps its license inside the 14-day
  grace but is never extended. Revocation is driven by Paddle events, and the
  key expires on its own either way.
- **Key sources.** `AGENTTAINT_LICENSE_KEY`, else `~/.config/agenttaint/license.key`
  (`agenttaint license activate <key>` writes it).
- **Signing.** Only the license server holds the private key
  (`AGENTTAINT_LICENSE_SIGNING_KEY`). Never commit it. `scripts/license_keygen.py`
  prints a new keypair; it is only needed when rotating keys.

```bash
agenttaint license activate ATP1....   # verify and store
agenttaint license status              # plan, features, expiry
agenttaint license refresh             # optional: fetch a renewed key
agenttaint license deactivate
```

`GET /api/v1/license` reports the same status over HTTP and never echoes the key.

## Environment variables

All optional; the feature is off without them.

| Variable | Side | Purpose |
|----------|------|---------|
| `PADDLE_WEBHOOK_SECRET` | server | Paddle notification destination secret. Without it the webhook answers 503. |
| `AGENTTAINT_LICENSE_SIGNING_KEY` | server | Base64 raw 32-byte Ed25519 private key used to issue keys. Without it the webhook and `refresh` answer 503. |
| `AGENTTAINT_LICENSE_PUBLIC_KEY` | client | Base64 raw 32-byte public key; overrides the embedded one. Only for self-signed or test setups. |
| `AGENTTAINT_PRO_PRICE_ID` | server | Price id that grants Pro. Default `pri_01m7r7zmmk1g29rp2y6t6px3mq`. Other prices are ignored. |
| `AGENTTAINT_LICENSE_KEY` | client | The license key (alternative to the key file). |
| `AGENTTAINT_LICENSE_SERVER` | client | Base URL used by `agenttaint license refresh`. |
| `NEXT_PUBLIC_PADDLE_CHECKOUT_ENABLED` | site build | Default off. `true` (together with `PADDLE_CLIENT_TOKEN`) opens Paddle checkout from the pricing page; anything else shows the waitlist. |

The billing server also needs the site database (`AGENTTAINT_SITE_DB_URL`) and
`AGENTTAINT_ADMIN_TOKEN` (24+ characters) for the admin list. In demo mode the
billing routes refuse to run without `AGENTTAINT_SITE_DB_URL`, because the demo
host's disk is ephemeral. Pro policy versions are stored in the same database;
without `AGENTTAINT_SITE_DB_URL` a self-hosted server falls back to a SQLite file
in its data directory.

## Billing API

| Route | Auth | Behaviour |
|-------|------|-----------|
| `POST /api/v1/billing/paddle/webhook` | `Paddle-Signature` | See below. |
| `GET /api/v1/billing/license/claim?transaction_id=` | none, rate limited (10/min per client) | Returns the key only for an **active** license linked to that transaction; 404 for anything else. |
| `POST /api/v1/billing/license/refresh` `{lid, key}` | the key itself | Checks the signature (an expired key is fine), returns a fresh key; 410 if revoked or lapsed, 401 if the key is not ours. Rate limited. |
| `GET /api/v1/billing/licenses` | `X-AgentTaint-Admin` | License list with the last 6 characters of each key, never the full key. |

These routes are exempt from the dashboard token (`AGENTTAINT_API_AUTH=required`)
because Paddle and license clients cannot send one; each authenticates itself as
shown.

### Webhook handling

- Signature: `Paddle-Signature: ts=<unix>;h1=<hex>[;h1=<hex>]`. The server computes
  HMAC-SHA256 of `"<ts>:<raw body>"` with `PADDLE_WEBHOOK_SECRET`, compares in
  constant time against every `h1`, and rejects timestamps more than 300 s away.
  Missing header 400; bad or stale signature 401.
- Idempotent on `event_id` (`agenttaint_billing_events`). A failed delivery rolls
  back completely, so Paddle's retry is safe.
- `subscription.created|activated|updated|resumed` with status `active`/`trialing`
  and a matching price: issue or renew the key.
- `subscription.canceled|paused`, or any subscription event whose status is
  `canceled`/`paused`: revoke. A subscription we already hold whose items no longer
  include the Pro price (plan change, item removed) is revoked too.
- `subscription.past_due`: revoke only once `next_billed_at` + 14 days has passed.
- `transaction.completed`: link the transaction (for claim) and, for an active
  license, extend `exp` to the paid period's end + 14 days.
- Events older than the last one applied to a license are ignored, so a late
  `updated` cannot resurrect a canceled license.
- Unknown events, other price ids (for subscriptions we do not hold) and malformed
  items get `200` and are recorded as ignored.

## Policy versions

`POST /api/v1/pro/policies` takes `{name, content, note, author}`. The content is
checked with the same loaders the proxy uses (`load_policy`, which includes the
Cedar policy set, and `load_gateway_options`); anything they reject, plus YAML
aliases and files over 64 KB, returns 422 and is not stored. The loaders ignore
keys they do not know, so a misspelled key is accepted, as it is in a file.

**Activation records a choice; it does not reload the running proxy.** The proxy
has no policy reload mechanism and reads its policy file at startup. To apply a
version, fetch it from `GET /api/v1/pro/policies/{name}/versions` (the `content`
field), write it to the proxy's policy file and restart the proxy. Rolling back
is activating an older version, followed by the same export and restart.

When `AGENTTAINT_API_AUTH` is not `off`, policy writes need the approver token
(`X-AgentTaint-Approver`), as confirmations do. With auth off, anyone who can
reach the API can add and activate versions, which still changes nothing in the
proxy by itself.

## Reports

`GET /api/v1/pro/reports?period=week|month&end=YYYY-MM-DD` covers 7 or 30 UTC days
ending on `end` (default today). "Untrusted" counts decisions where the gateway
recorded an untrusted span behind an argument; decisions stored before reasons
were recorded count as not untrusted. At most 50,000 decisions are read per
report and `truncated` says when that cap applied. Add `&format=md` or
`&format=csv` to download.

## Public demo

With `AGENTTAINT_DEMO_MODE=1` the Pro GET routes open as a read-only preview over
the seeded demo session and a fixed example policy, with `"demo": true` in the
response. Every Pro write returns 403, whatever license or token is sent. The
preview exists only on a server that itself runs in demo mode; it unlocks nothing
on any other server.

## Paddle setup

1. In Paddle, create the product "AgentTaint Pro" with a $15.00 monthly price and
   copy its price id (`pri_...`). If it is not `pri_01m7r7zmmk1g29rp2y6t6px3mq`,
   set `AGENTTAINT_PRO_PRICE_ID`.
2. The public key embedded in `agenttaint_pro` (`verify.py`,
   `GhQMoyFygztVSB5WYKb1ik/1E43+wEtW2ffaLRtHs88=`) already pairs with a private key
   the owner keeps outside the repository. Set that private key as
   `AGENTTAINT_LICENSE_SIGNING_KEY` on the server. Run `python scripts/license_keygen.py`
   only when rotating keys; then ship the new public key as
   `AGENTTAINT_LICENSE_PUBLIC_KEY` or in a new release.
3. Paddle > Developer tools > Notifications > New destination:
   - URL: `https://<host>/api/v1/billing/paddle/webhook`
   - Events: `subscription.created`, `subscription.activated`, `subscription.updated`,
     `subscription.resumed`, `subscription.canceled`, `subscription.paused`,
     `subscription.past_due`, `transaction.completed`
4. Copy the destination's secret key into `PADDLE_WEBHOOK_SECRET`.
5. Set `AGENTTAINT_SITE_DB_URL` and `AGENTTAINT_ADMIN_TOKEN`, deploy, and use
   Paddle's webhook simulator to send a `subscription.activated` event. It should
   appear in `GET /api/v1/billing/licenses`.
6. After checkout the success page calls the claim route with the Paddle
   transaction id. The Paddle account is live, so the only gate is
   `NEXT_PUBLIC_PADDLE_CHECKOUT_ENABLED` (default off). Set it to `true`, with
   `PADDLE_CLIENT_TOKEN`, once `PADDLE_WEBHOOK_SECRET` and
   `AGENTTAINT_LICENSE_SIGNING_KEY` are set and the simulator test in step 5
   passes, so no buyer pays without receiving a key. The site build must be
   redeployed for the flag to take effect.

No Paddle API key is needed: the server makes no calls to the Paddle API. It only
verifies signed webhooks (`PADDLE_WEBHOOK_SECRET`), and the browser uses the public
client-side token (`PADDLE_CLIENT_TOKEN`). No outbound email is sent: the buyer
receives the key from the claim route.
