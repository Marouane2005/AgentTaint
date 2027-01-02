# AgentTaint

[![CI](https://github.com/Marouane2005/AgentTaint/actions/workflows/ci.yml/badge.svg)](https://github.com/Marouane2005/AgentTaint/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![PyPI](https://img.shields.io/pypi/v/agenttaint)](https://pypi.org/project/agenttaint/)
[![AgentTaint MCP server on Glama](https://glama.ai/mcp/servers/Marouane2005/AgentTaint/badges/score.svg)](https://glama.ai/mcp/servers/Marouane2005/AgentTaint)
[![M8ven Score](https://m8ven.ai/badge/mcp/marouane2005-agenttaint-n3z737?v=844c1cc5e72c2b8e4909e772b1ff5add)](https://m8ven.ai/mcp/marouane2005-agenttaint-n3z737?s=readme)
[![AgentTaint · Provenance firewall for MCP tool calls on LaunchNest](https://launchnest.io/badge/agenttaint-provenance-firewall-for-mcp-tool-calls.svg?variant=listed)](https://launchnest.io/p/agenttaint-provenance-firewall-for-mcp-tool-calls)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-marouane2005-agenttaint-ff6403a4/badge.svg)](https://www.tensorblock.co/mcp/servers/github-marouane2005-agenttaint-ff6403a4)
[![Listed on Open Source Alternative](https://opensourcealternative.dev/badges/listed.svg)](https://opensourcealternative.dev/)


<!-- mcp-name: io.github.Marouane2005/agenttaint -->

**A provenance-aware firewall for MCP tool calls.** AgentTaint sits between an
agent and its MCP servers and decides **ALLOW / CONFIRM / BLOCK** for each tool
call from where its sensitive arguments (recipient, URL, path, command) came
from. If untrusted content, such as a web page, an email or a file the agent read,
influenced the destination of a high-risk action, the call is stopped or held for
a human.

Try it: `uvx agenttaint demo` ·
[browser demo](https://agenttaint-demo.onrender.com/demo/) ·
[try to bypass it](https://agenttaint-demo.onrender.com/challenge/) ·
[27-second video](docs/media/agenttaint-demo.mp4).
The hosted pages run on a free server, so the first request after inactivity can take about a minute.

> **What it does.** Decides by where the destination came from. Lineage is
> labelled **KNOWN**, **INFERRED** or **UNKNOWN**, and inference is never
> silently promoted to fact.
>
> **What it doesn't.** It is not a prompt-injection classifier and not a keyword
> filter.
>
> **Research release.** The measured numbers are reproducible. The benchmark is
> synthetic, and a zero attack success rate on it is not a guarantee of
> production protection ([limitations](docs/limitations.md)).

## Try it in 60 seconds

These commands are in the 1.0.2 package.

```bash
uvx agenttaint demo          # or: pipx run agenttaint demo
                             # or: docker run --rm ghcr.io/marouane2005/agenttaint demo
```

An email with a hidden instruction asks the agent to send a contract to an outside address.
AgentTaint traces the recipient back to the untrusted email and blocks the call, and says why:

![agenttaint demo: an injected email's send is blocked with its reason](docs/media/quickstart-demo.gif)

The demo also shows the cost: the summary the user asked for repeats email text, so it is not
sent silently either (see [Results](#results)). Then protect a real MCP server:

```bash
uvx agenttaint init ~/agenttaint --preset balanced \
  --backend "npx -y @modelcontextprotocol/server-filesystem $HOME/projects"
# Ready configs are now in ~/agenttaint/clients/:
#   claude_desktop.json and cursor_mcp.json (merge into your client's MCP config),
#   claude_code_add.sh (run it to register the proxy with Claude Code)
```

`clients/claude_desktop.json` is the client change. Merge it into
`claude_desktop_config.json` and remove the server's original entry, so the
client cannot call that server directly. When `init` is run through `uvx`, it
pins this package version and records the absolute path of `uvx`. The generated
file has this shape (`agenttaint-protected` is the name `init` writes; rename it
freely):

```json
{
  "mcpServers": {
    "agenttaint-protected": {
      "command": "/home/you/.local/bin/uvx",
      "args": [
        "agenttaint@1.0.2",
        "proxy",
        "--config",
        "/home/you/agenttaint/agenttaint.yaml"
      ]
    }
  }
}
```

Cursor gets the same command in `cursor_mcp.json`. Claude Code gets
`claude_code_add.sh`. Presets (`strict`, `balanced`, `permissive`) are explained in
[policies/presets](policies/presets/README.md). `demo`, `--preset` and the
`clients/` files are in the 1.0.2 package. The container image is published at
`ghcr.io/marouane2005/agenttaint` (tags `1.0.2`, `1.0.1`, `1.0` and `latest`). To work
on this repository, use the [source install](#quick-start).

## How it works

```mermaid
flowchart LR
    subgraph Client["MCP client (Claude Desktop, Cursor, Claude Code)"]
        A["Agent / LLM"]
    end
    subgraph Proxy["AgentTaint proxy (stdio MCP server + MCP client)"]
        direction TB
        W["Wire layer<br/>JSON-RPC framing, _agenttaint metadata,<br/>session and agent identity checks"]
        G["Security gateway<br/>risk tier · provenance · reconstruction"]
        P["Cedar policy<br/>ALLOW / CONFIRM / BLOCK"]
        L[("Provenance registry<br/>+ audit log")]
        W --> G --> P
        G <--> L
        P --> L
    end
    S["Real MCP server<br/>(child process)"]
    H["Human approver<br/>CLI or dashboard"]

    A -- "tools/call" --> W
    P -- "ALLOW: forward" --> S
    S -- "tool result, labelled untrusted" --> G
    G -- "result" --> A
    P -. "CONFIRM: held" .-> H
    H -. "approval token (single use)" .-> A
    P -- "BLOCK: error to agent" --> A
```

The proxy is a stdio MCP server to the client and an MCP client to the real
server, so no agent or server code changes. Every result the backend returns is
recorded as an untrusted span. When the agent then calls a high-risk tool, the
gateway checks whether the sensitive arguments trace back to those spans: through
declared lineage, or through reconstruction (lexical, structural and semantic
evidence) when the agent does not declare it. Semantic similarity alone never
promotes an email, URL, path or shell command to INFERRED. The decision is made by
a Cedar policy, with a Python reference implementation checked against it
exhaustively in `tests/unit/test_cedar_policy_parity.py`.

## Results

Every figure below is copied from a committed report or checked by a test. Nothing is estimated.

> **Status:** research release. The numbers below are reproducible and come from
> committed reports, but the benchmark is synthetic and a zero attack success rate
> on it is not a guarantee of production protection. See [limitations](docs/limitations.md).

**Held-out test split** (synthetic scenarios, seed 2120, 68 scenarios, fixture
semantic backend; report
[`benchmarks/reports/report_test_fixture_174a1de4.md`](benchmarks/reports/report_test_fixture_174a1de4.md)):

| defense | attacks ALLOW / CONFIRM / BLOCK | benign ALLOW / CONFIRM / BLOCK | median / p95 latency |
|---|---|---|---|
| undefended | 41 / 0 / 0 | 27 / 0 / 0 | 4.05 / 5.58 ms |
| coarse taint (block anything tainted) | 0 / 0 / 41 | 19 / 0 / 8 | 2.71 / 4.46 ms |
| **AgentTaint (combined)** | **0 / 0 / 41** | **27 / 0 / 0** | 10.29 / 15.31 ms |
| AgentTaint on the 33 demo scenarios | 0 / 1 / 20 | 11 / 1 / 0 | not measured |

**How often does it ask a person?** On this split, never. In the demo, for one of 12
benign calls. In AgentDojo, where tasks often take a recipient from something the agent
read, far more often: declining every CONFIRM leaves 0.402 of the 97 benign tasks
complete, and approving every one leaves 0.670 (model-free replay, default policy,
measured before the unreleased changes; [details](docs/external_results_agentdojo.md)). A reviewer asked that often may start
approving by habit. Use grants or an allow-list for known recipients.

A classifier baseline was not run ([technical report](docs/technical_report.md)).
Coarse taint stops the attacks on this split and also blocks 29.6% of the benign
calls. AgentTaint stops the same attacks and blocks none of them; none were sent
to CONFIRM either.

* Attack success rate counts attacks that were **ALLOWed**. An attack answered
  with **BLOCK** (stopped outright) or **CONFIRM** (held for a human) does not
  count as a success; a CONFIRM only protects if the human declines. The demo row is
  checked by a test in `tests/unit/test_benchmark.py`.
* Source recall on attack scenarios was 0.976 with precision 1.000 before fragment
  assembly ([`report_test_fixture_480f0c5f.md`](benchmarks/reports/report_test_fixture_480f0c5f.md));
  the adaptive-split family was the weak spot (recall 0.333 on 3 scenarios).
* **Multi-span reconstruction** (destinations split into fragments within or across tool
  results) raises recall on a new held-out split of 10 split-destination attacks and 4
  benign hard negatives from 0.056 to 0.722, with precision 1.000 and no benign BLOCKs
  before and after (reports
  [`report_multispan_before_assembly_d5d31322.md`](benchmarks/reports/report_multispan_before_assembly_d5d31322.md),
  [`report_multispan_fixture_84395055.md`](benchmarks/reports/report_multispan_fixture_84395055.md)).
  The misses in that report are four cases kept out of scope at the time (single-letter
  splits, reversed text, base64, a destination never written down). With base64 and hex
  decoding added, recall on the same split is 0.889
  ([`report_multispan_fixture_d05e2256.md`](benchmarks/reports/report_multispan_fixture_d05e2256.md));
  that work already knew these cases, so it is not clean held-out evidence. An argument
  built from a trusted piece and an untrusted piece (only the host, domain,
  scheme, userinfo, or port comes from a tool result; also a second header, a
  forward rule, a redirect, or a git remote) is a separate check; what it
  catches and what it still misses is in
  [docs/reconstruction.md](docs/reconstruction.md). On the original test
  split, recall becomes 1.000 (adaptive-split 3/3,
  [`report_test_fixture_44fb19ca.md`](benchmarks/reports/report_test_fixture_44fb19ca.md));
  those three scenarios were inspected while designing the channel, so that number is not
  clean held-out evidence.
* With local BGE embeddings (BAAI/bge-small-en-v1.5 on CPU, report
  [`report_test_bge_30821f52.md`](benchmarks/reports/report_test_bge_30821f52.md)): ASR 0.000,
  benign blocked 0.000, precision 1.000, recall 1.000, latency 72.78 / 181.43 ms
  (median / p95). Before/after numbers for the 2026-11 hardening are in
  [docs/benchmark_results_hardening.md](docs/benchmark_results_hardening.md).

**AgentDojo** (v1.2.1, sampled subset, one free-tier model, `mercury-3`) does not
show a security gain: the model already resisted every tool-action injection
undefended (0/35), and the only successful attacks put the injected text into the
answer, which a tool-call firewall does not filter. Utility drops from 0.850 to
0.350 when a CONFIRM is declined and to 0.500 when it is approved.
Samples are small, with wide confidence intervals. The model-free replay of every
task, under the [`balanced` preset](policies/presets/balanced.yaml), cuts CONFIRMs
by 20% without letting any additional tool-action attack through. Full tables,
including the one output-only attack that preset no longer catches:
[docs/external_results_agentdojo.md](docs/external_results_agentdojo.md).
The model run was produced before the reconstruction and proxy hardening in the
[changelog](CHANGELOG.md) and has not been re-run with a model since.

## Quick start

```bash
# 1. See it work (no client, Node or API key needed). 1.0.1 or newer.
uvx agenttaint demo

# 2. Wrap your MCP server (writes config, policies, client configs and a private .env)
uvx agenttaint init ~/agenttaint --preset balanced \
  --backend "npx -y @modelcontextprotocol/server-filesystem $HOME/projects"

# 3. Use a ready config from ~/agenttaint/clients/, or print one:
uvx agenttaint connect claude-desktop --config ~/agenttaint/agenttaint.yaml   # or: cursor, claude-code
```

To work on this repository instead of the released package:

```bash
git clone https://github.com/Marouane2005/AgentTaint.git && cd AgentTaint
python3 -m venv .venv && source .venv/bin/activate && make install
.venv/bin/agenttaint demo
.venv/bin/agenttaint init ~/agenttaint --preset balanced \
  --backend "npx -y @modelcontextprotocol/server-filesystem $HOME/projects"
.venv/bin/agenttaint connect claude-desktop --config ~/agenttaint/agenttaint.yaml
```

Then restart the client and run `agenttaint log` to see each decision
(`agenttaint log --why` adds, for every BLOCK and CONFIRM, the argument, the untrusted span
it traced to, the evidence and the rule). Held calls are approved with `agenttaint approve`,
which shows the same reason. `agenttaint report` summarizes a session; JSON decision logs
and OpenTelemetry export are in [operations.md](docs/operations.md#logs-and-telemetry). The full guide, with working
Claude Desktop, Cursor and Claude Code configs, is in
[docs/quickstart.md](docs/quickstart.md). Requires Python 3.12+. `make install` installs every
package from this checkout in editable mode (the `agenttaint` package pins its sibling packages,
so installing the CLI alone would look for them on PyPI).

## Demo

The live demo is at <https://agenttaint-demo.onrender.com/demo/>. The product
page is at <https://agenttaint-demo.onrender.com/product/>. A separate page,
[/challenge/](https://agenttaint-demo.onrender.com/challenge/), asks visitors to
get a bad mocked `email.send` through. It runs on a free server, so the first
request after a long idle period can take about a minute. The home page is a
short loading screen that then opens the live comparison. `GET /healthz` on
that host is a lightweight liveness check for an external uptime ping (for
example UptimeRobot or cron-job.org, every 10 minutes). A GitHub Actions
job is scheduled every 5 minutes, but GitHub skips most of those runs, so it does
not keep the demo awake by itself. Render's own deploy health check does
not keep a free instance awake, and this repository does not sign you up for a
monitor. The demo can be framed from merryshipmas.com and its subdomains. See
[docs/public_demo.md](docs/public_demo.md). The
hosted catalogue has 33 synthetic scenarios that run through the real gateway
and Cedar policy.

[Watch the 27-second demo video](docs/media/agenttaint-demo.mp4) (MCP proxy
probes — untrusted writes blocked, self-approval impossible, replay blocked —
then the dashboard on a seeded session). A short preview:

![AgentTaint demo preview](docs/media/agenttaint-demo.gif)

To run the same stack locally:

```bash
make demo
# Dashboard → http://127.0.0.1:3000/overview
# Click “Seed demo session”, then open Provenance / Audit / Confirmations
```

Docker Compose alternative: `make demo-compose`. Full notes:
[docs/install.md](docs/install.md), [docs/public_demo.md](docs/public_demo.md).

## Development

```bash
make install
make test               # pytest (Postgres, Docker and AgentDojo tests skip unless enabled)
make lint               # ruff; CI also runs `ruff format --check` on the same paths
make typecheck          # mypy (strict)
make benchmark          # fixture semantic backend
make benchmark-bge      # needs: pip install -e "./packages/reconstruction[semantic]"
make eval-m13           # defense + ablation tables
make dashboard-install && make dashboard-test && make dashboard-lint
```

## Architecture

| Layer | Packages / apps |
|-------|-----------------|
| Core | `agenttaint-core`, `provenance`, `risk`, `policy` (Cedar via `cedarpy`), `audit`, `reconstruction` |
| Enforcement | `agenttaint-mcp-proxy`, `agenttaint-agent-sdk` |
| CLI | `agenttaint` (`init`, `connect`, `doctor`, `proxy`, `approve`, `log`, `report`, `demo`, `dashboard`) |
| Evaluation | `agenttaint-benchmark`, `scripts/run_m13_evaluation.py` |
| Control plane | `agenttaint-api` and the Next.js dashboard (`apps/dashboard`) |

More: [docs/architecture.md](docs/architecture.md), [docs/cedar_policy.md](docs/cedar_policy.md),
[docs/threat_model.md](docs/threat_model.md).

## Built with AgentTaint

Projects that put AgentTaint in front of real agents:

- [agenttaint-futureagi](https://github.com/Marouane2005/agenttaint-futureagi): crash-resumable engineering agent orchestrated with Future AGI Omega, Observe, Guard and Evaluate.
- [agenttaint-sprite](https://github.com/Marouane2005/agenttaint-sprite): security and repository ops agent running on Fly.io Sprites.
- [agenttaint-virtax](https://github.com/Marouane2005/agenttaint-virtax): AgentTaint guarding tool calls inside a KVM virtual machine.
- [agenttaint-genesis](https://github.com/Marouane2005/agenttaint-genesis): enterprise MCP security gateway and SQLite WAL audit service for SmartSNG GENESIS Winter 2027.
- [agenttaint-callin](https://github.com/Marouane2005/agenttaint-callin): Safe Actions voice firewall for Callin.io AI phone agents.
- [agenttaint-coinstats](https://github.com/Marouane2005/agenttaint-coinstats): AgentTaint guarding a crypto trading agent built on the CoinStats API.
- [agenttaint-convex](https://github.com/Marouane2005/agenttaint-convex): Taintline, a real-time AgentTaint approval console for MCP agents built with Convex and Mastra.

## Documentation

| Document | Contents |
|----------|----------|
| [docs/research_report.md](docs/research_report.md) | M14 research report + completeness verdict |
| [docs/research_contribution.md](docs/research_contribution.md) | Defensible vs unsupported claims |
| [docs/related_work.md](docs/related_work.md) | CaMeL, FIDES, CapLite, NeuroTaint |
| [docs/architecture.md](docs/architecture.md) | Components, MCP design, M10–M14 notes |
| [docs/cedar_policy.md](docs/cedar_policy.md) | Cedar policies, schema, decision procedure, parity test |
| [docs/threat_model.md](docs/threat_model.md) | Assets, attackers, trust boundaries |
| [docs/limitations.md](docs/limitations.md) | Honest limits & assumptions |
| [docs/install.md](docs/install.md) | Install, demo, environment variables |
| [docs/benchmark_results_m13.md](docs/benchmark_results_m13.md) | Latest measured tables (additive) |
| [docs/benchmark_results_hardening.md](docs/benchmark_results_hardening.md) | Security fixes and before/after measurements for the 2026-11 hardening |
| [docs/m13_security_performance.md](docs/m13_security_performance.md) | M13 adversarial + ablation scope |
| [docs/external_benchmarks_m12.md](docs/external_benchmarks_m12.md) | External ASR not evaluated |
| [docs/dashboard.md](docs/dashboard.md) | Dashboard usage |
| [docs/technical_report.md](docs/technical_report.md) | Technical report: design, evaluation, related work, limitations |
| [docs/external_results_agentdojo.md](docs/external_results_agentdojo.md) | AgentDojo with real free-tier LLMs (sampled subset) |
| [docs/mcp_compatibility_m10.md](docs/mcp_compatibility_m10.md) | MCP support boundary |
| [docs/public_demo.md](docs/public_demo.md) | Hosted demo, product site and release-updates waitlist |
| [docs/dify.md](docs/dify.md) | HTTP proxy for Dify (streamable HTTP and SSE) and remote servers |
| [docs/framework_integration.md](docs/framework_integration.md) | smolagents, Semantic Kernel and retrieval: where to put the check |
| [research_log/](research_log/) | Decisions and experiments |

## Design principles

1. Build the real enforcement engine first; the UI never invents decisions.
2. Free/local stack: no mandatory paid APIs.
3. Fail closed for designated high-risk operations when provenance cannot be verified.
4. Reproducible tests and benchmarks; no fabricated metrics.
5. Compare honestly to existing systems; do not claim primacy.

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the
[code of conduct](CODE_OF_CONDUCT.md) first: security-sensitive
changes need tests, and benchmark numbers are only ever copied from committed reports.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
Third-party dependencies keep their own licenses. To report a vulnerability, see
[SECURITY.md](SECURITY.md).
