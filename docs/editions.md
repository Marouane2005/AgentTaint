# Editions: AgentTaint (free) and AgentTaint Pro

## AgentTaint (free, Apache-2.0)

Everything that protects your agent is free and open source, and always will be:

- the MCP proxy and the security gateway (risk tiers, provenance, reconstruction, Cedar
  policies, ALLOW / CONFIRM / BLOCK with reasons);
- out-of-band human approvals (`agenttaint approve`, dashboard approver token);
- the audit store, `agenttaint log` and `agenttaint report`, OpenTelemetry export;
- the local dashboard and control-plane API;
- policy presets, the trust registry and the benchmarks.

Install it from PyPI:

```bash
pip install agenttaint
```

The free edition never downloads, installs or loads Pro code, and it never needs a
license key. Removing or expiring a Pro license cannot weaken a security decision:
enforcement does not consult licensing at all.

## AgentTaint Pro (commercial)

Pro adds team features on top of the free edition: decision history with export, policy
version records and team reports, plus priority support. It is a separate package,
distributed from AgentTaint's private package index (never from PyPI) under a commercial
licence. Pricing and availability: see the pricing page on the AgentTaint site.

## How the two fit together

Pro is an optional plugin. A server runs it only when **both** are true:

1. the `agenttaint-pro` package is installed (from the private index), and
2. the operator enables it explicitly with `AGENTTAINT_PLUGINS=pro`: in the process
   environment, or in the `.env` next to `agenttaint.yaml` when the server is started
   with `agenttaint dashboard`. Plugin CLI subcommands need it in the shell environment.

Plugin loading is deliberately narrow:

- only plugin ids AgentTaint knows are accepted (today: `pro`); entry points are never
  scanned and module paths cannot be configured;
- before any plugin code runs, AgentTaint checks that the installed `agenttaint-pro`
  distribution (version 1.0 or later) really provides the module it would import;
- a plugin can only add API routes under `/api/v1/pro`, a UI under `/pro/` and new CLI
  subcommands; it cannot replace built-in commands or routes;
- the MCP proxy never loads plugins;
- any plugin problem is logged and the free edition keeps working. `agenttaint doctor`
  reports it.

`GET /api/v1/capabilities` shows what a server offers, for example
`{"edition": "free", "plugins": [], "features": [], ...}`.

### The `agenttaint-pro` project on PyPI

The PyPI project of that name, if present, is a placeholder held by the maintainer so
nobody else can publish under the name. It contains only an import error and AgentTaint
refuses to load it.
