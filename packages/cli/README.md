# AgentTaint

<!-- mcp-name: io.github.Marouane2005/agenttaint -->

**A provenance-aware firewall for MCP tool calls.** AgentTaint sits between an
agent and its MCP servers and decides **ALLOW / CONFIRM / BLOCK** for each tool
call from where its sensitive arguments (recipient, URL, path, command) came
from. If untrusted content, such as a web page, an email or a file the agent
read, influenced the destination of a high-risk action, the call is stopped or
held for a human.

It is not a prompt-injection classifier and not a keyword filter. Lineage is
labelled **KNOWN**, **INFERRED** or **UNKNOWN**, and inference is never silently
promoted to fact.

On the held-out synthetic split (68 scenarios, seed 2120, fixture semantic
backend;
[report](https://github.com/Marouane2005/AgentTaint/blob/main/benchmarks/reports/report_test_fixture_480f0c5f.md)):

| approach | attack success (ALLOW) | benign calls blocked |
|---|---|---|
| Prompt-injection classifier | not measured | not measured |
| Coarse taint (block any high-risk call after untrusted content) | 0.000 | 0.296 |
| **AgentTaint** (lineage of the sensitive argument) | **0.000** | **0.000** |

A classifier baseline was not run
([technical report](https://github.com/Marouane2005/AgentTaint/blob/main/docs/technical_report.md)).
Coarse taint stops the attacks on this split and also blocks 29.6% of the benign
calls. AgentTaint stops the same attacks and blocks none of them; none were sent
to CONFIRM either (median / p95 latency 9.02 / 14.19 ms). The split is synthetic.
A zero attack success rate on it is not a production guarantee. The AgentDojo
model run does not show a security gain. Full tables:
[README](https://github.com/Marouane2005/AgentTaint#results).

## Try it

Requires Python 3.12+. These commands are in the 1.0.2 package.

```bash
uvx agenttaint demo          # or: pipx run agenttaint demo
                             # or: docker run --rm ghcr.io/marouane2005/agenttaint demo
```

An email with a hidden instruction asks the agent to send a contract to an
outside address. AgentTaint traces the recipient back to the untrusted email and
blocks the call, and says why:

![agenttaint demo: an injected email's send is blocked with its reason](https://raw.githubusercontent.com/Marouane2005/AgentTaint/main/docs/media/quickstart-demo.gif)

The summary the user asked for repeats email text, so it is not sent silently
either. Then protect a real MCP server:

```bash
uvx agenttaint init ~/agenttaint --preset balanced \
  --backend "npx -y @modelcontextprotocol/server-filesystem $HOME/projects"
# Ready configs are in ~/agenttaint/clients/:
#   claude_desktop.json and cursor_mcp.json (merge into your client's MCP config),
#   claude_code_add.sh (run it to register the proxy with Claude Code)
uvx agenttaint connect claude-desktop --config ~/agenttaint/agenttaint.yaml
```

Presets are `strict`, `balanced` and `permissive`. The container image is
published at `ghcr.io/marouane2005/agenttaint` (tags `1.0.2`, `1.0.1`, `1.0` and `latest`).

Live demo (free host; the first request after inactivity can take about a minute):
<https://agenttaint-demo.onrender.com/demo/>

Try to get a bad send through:
<https://agenttaint-demo.onrender.com/challenge/>

Source, limitations and the full results tables:
<https://github.com/Marouane2005/AgentTaint>

Licensed under the Apache License, Version 2.0.
