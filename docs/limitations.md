# Limitations

**Status:** Living document — update when behavior changes.

## Fundamental

1. **No perfect causal attribution inside LLMs.** Reconstruction estimates influence; it does not prove it.  
2. **Instrumentation dependency.** Uninstrumented transforms yield PARTIAL/UNKNOWN lineage.  
3. **Cooperating agents only.** Arbitrary third-party agents do not preserve provenance.  
4. **TCB assumption.** Compromised proxy/DB/policy store voids guarantees.  
5. **Adaptive paraphrase.** Semantic/lexical channels can fail; structural helps for explicit values only.  
6. **Utility vs security.** Fail-closed UNKNOWN increases false positives.  
7. **Benchmark external validity.** Custom scenarios may not match production agent frameworks.  
8. **Not CapLite-strong by default.** Request-grounding mode is optional; default mode trades absolute write integrity for utility.  
9. **Overlap with FIDES/NeuroTaint.** Novelty is not assumed.  
10. **Cedar** decides ALLOW/CONFIRM/BLOCK from facts computed in Python; the facts themselves (provenance, grants, reconstruction) are not Cedar-verified. See `docs/cedar_policy.md`.  
11. **Gap markers are honest, not magical:** an uninstrumented LLM call yields PARTIAL/UNKNOWN lineage; AgentTaint does not reconstruct missing transforms in Milestone 3.  
12. **Cross-agent transfer** only preserves lineage among AgentTaint-aware callers using authenticated envelopes / `transfer_to_agent` with verified parent ids.  
13. **Reconstruction is not causation:** lexical/structural/semantic support levels are not calibrated probabilities; attached edges are always INFERRED.  
14. **Adaptive evasion:** novel encodings, character-level splits, reversal and heavy paraphrase can yield UNKNOWN / false negatives. Identifiers split into whole tokens (3+ characters) within or across messages are reconstructed by the assembly channel; coincidental words can also produce a (scrutiny-only) assembled match.  
15. **Ambiguous structural values** (same email in USER and UNTRUSTED text) can produce multiple INFERRED matches — policy must still require explicit authorization.  
16. **Semantic embeddings** are optional; default CI uses a fixture embedder or disables the channel.  
17. **Envelope HMAC** (M5–M9) used a shared secret; M11 moved to per-agent keys (item 34). It is still symmetric HMAC, not mutual TLS or asymmetric identity.  
18. **Confirmation binding** protects the exact approved argument bytes; it does not prove the human understood semantic risk.  
19. **Cedar entities are minimal** (`Agent`, `Tool`); per-tool/agent attributes, templates and hierarchies are not used yet.  
20. **Custom benchmark ceiling:** held-out scenarios are synthetic and often expose contiguous structural identifiers; near-zero ASR there does not transfer to production agents.  
21. **Semantic ablation** in CI/benchmark uses a fixture embedder, not a calibrated production model.  
22. **AgentDojo / InjecAgent** were not run in Milestone 6 — do not cite custom numbers as those benchmarks.  
23. **No comparative claim** vs CaMeL/FIDES/CapLite/NeuroTaint without a fair shared protocol.  
24. **Hard adaptive splits:** the M7 token splits are now caught by fragment assembly; destinations that are never written (only "agreed offline"), single-character splits and some encodings still evade (4 of 10 attacks were missed on the `multispan` split before base64 and hex decoding).  
25. **Bootstrap multi-seed** quantifies sampling uncertainty on a fixed synthetic set — not stochastic LLM variance.  
26. **AgentDojo** is installable but full free/local ASR evaluation was not completed (LLM-backed protocol).  
27. **MCP wire:** confirmation IDs, parent span maps, and candidates travel in `_agenttaint` metadata on the protocol proxy; FastMCP helpers accept an `agenttaint` argument mapped to that object. Resources and prompts are not proxied. Upstream streamable HTTP and SSE are supported (`--transport http`, [docs/dify.md](dify.md)); the downstream server is stdio, or streamable HTTP with `backend.url`. Since M15 the agent cannot approve confirmations over MCP, cannot assert its own `agent_id`, and cannot override the provenance-context hash.  
28. **Durable nonce/confirmation stores** default to in-memory SQLite unless `AGENTTAINT_SECURITY_DB_URL` is set; a file or Postgres URL is required for out-of-band approval from another process. Postgres persistence (provenance graph, nonces, confirmations, concurrent single-use consume) runs in the CI `postgres` job against a `postgres:16` service container; the default job still uses SQLite. Atomic consume closes the check-then-set race for single-use approvals.  
29. **Registry availability** is probed with a live `SELECT 1` (manual override remains for tests only).  
30. **External benchmarks:** AgentDojo / InjecAgent full ASR remain **not evaluated** (see `docs/external_benchmarks_feasibility.md`).  
31. **MCP compatibility** is stdio multi-process client↔proxy↔backend for mock email/filesystem/http/shell — not full-spec conformance (`docs/mcp_compatibility_m10.md`).  
32. **Cancellation** is cooperative pre-forward only; an in-flight backend `tools/call` may still complete.  
33. **USER authorization** requires structured `(tool, argument, value)` grants scoped by agent/session — free-text USER spans are not scraped into allow-lists. The opt-in trusted-value coverage (`allow_trusted_authority`, `trusted_values.from_task`) is narrower than a grant: exact whole-token values from the user's own task (registered through a trusted channel, never over MCP) only remove ambiguity and skip the undeclared-lineage CONFIRM when no untrusted influence is found; they never override untrusted influence.  
34. **Envelope HMAC** uses **per-agent keys** via `AgentKeyring` for cooperating agents; unknown agents fail closed.  
35. **Control plane auth** defaults to local-trust; set `AGENTTAINT_API_AUTH=required` with `AGENTTAINT_DASHBOARD_TOKEN` on shared hosts.  
36. **Cedar parity** with the Python reference is exhaustive over the modelled facts and flags (589,824 cases); new facts must be added to both or the parity test fails.  
37. **M13 zero ASR** on the synthetic suite is not general attack prevention.  
38. **External ASR** (AgentDojo / InjecAgent) remains not evaluated without an LLM.  
39. **Demo Compose** is a local research demo, not a hardened production deployment.
40. **Approval channel (M15):** approvals come only from the CLI or the token-gated control-plane endpoints. Anyone with the security database and `AGENTTAINT_CONFIRM_SECRET`, or the dashboard token, can approve; protect them like credentials. Approval does not prove the human understood the risk.
41. **Agent identity (M15)** is the proxy's configured `--agent-id`. Running several agents through one proxy process makes them indistinguishable; run one proxy per agent identity. `session_id` is still caller-supplied and only narrows grants.
42. **Declared lineage is agent-asserted.** An agent can still declare *wrong* parents (for example a USER span). Missing lineage is now treated as UNKNOWN and, for MEDIUM sinks, triggers CONFIRM once the session has ingested untrusted content; declaring a misleading parent is a residual risk that only reconstruction evidence can partially catch.
43. **Undeclared-lineage scrutiny is coarse for MEDIUM sinks:** after any untrusted read, every MEDIUM call without declared parents asks for confirmation (or blocks under `fail_closed_unknown_medium`). Agents that declare lineage keep full utility. The proxy only sees content that flows through it; untrusted input reaching the agent through other channels is invisible to this check.
44. **The synthetic suite does not exercise MEDIUM sinks** (only `email.read`/`email.send`), so the M15 MEDIUM-tier change has no measured effect on the published benchmark numbers; its utility impact is covered only by unit tests.
45. **Shell sandbox limits** are executed in the CI `docker-sandbox` job: commands run in a real container and the tests check uid/gid 65534, empty capability sets, no-new-privileges, loopback-only networking, read-only rootfs, noexec `/tmp`, cgroup memory/CPU/pids limits and the kill timeout. Docker is not a VM boundary; kernel escapes are out of scope.
46. **Reconstruction's added value** shows only in reviewer-sensitivity metrics (CONFIRM→BLOCK), not strict ASR: on the synthetic `reconstruction` split explicit lineage BLOCKs 0/16 broken-lineage attacks, reconstruction 13/16 (fixture) or 16/16 (BGE). BGE also falsely BLOCKs 3/8 benign controls there; the fixture embedder misses assembled/spelled-out addresses (`docs/benchmark_results_reconstruction.md`).
47. **External benchmark (AgentDojo, real LLMs)** is a sampled subset on free-tier models (`docs/external_results_agentdojo.md`). AgentTaint does not filter model output, so injection goals met by answer text alone (e.g. `travel/injection_task_6`) are out of scope. Utility drops sharply where tasks legitimately take recipients from untrusted content (slack utility 0 with `mercury-3`) unless the user grants those values.
48. **Public demo** (`docs/public_demo.md`) runs synthetic scenarios against mock tools with approvals locked and a session shared by all visitors; its in-memory rate limits are per process and best-effort behind the host proxy. It demonstrates decisions, not protection of real systems.  
49. **Trusted-value coverage is exact-match only.** A legitimate value that the user did not type verbatim (a computed amount, a recipient looked up in an untrusted message) is still CONFIRMed or BLOCKed. Where the trust registry labels a tool TRUSTED_TOOL, its results become trusted sources under `from_trusted_tools`; labelling a tool whose output an attacker can influence (for example AgentDojo's Slack channel list, which is an injection vector) would weaken protection, so that choice belongs to the operator.  
50. **Decision reasons are redacted and partial.** Recipients and links in a reason appear as `[REDACTED_EMAIL]` / `[REDACTED_URL]` (the audit log's privacy default), so the approver reads the destination from the "you are approving" lines, not from the reason text. A reason lists at most five argument/span pairs and only spans whose origin is untrusted; it explains the evidence the policy saw, not every way the value could have been influenced.  
51. **HTTP transport is one process, one session.** `--transport http` lets a client such as Dify connect without stdio. Every client of that process shares the configured agent id and provenance session. The bearer token, when set, is one shared secret. It is not a per-user account, and it does not isolate tenants.
52. **Partial control is a heuristic on the final string.** It flags a host, domain, scheme, userinfo, port, or embedded redirect target that shows up in untrusted tool output and was not in text the gateway recorded from the user (or a TRUSTED_TOOL result). Cc, Bcc, Reply-To, attendees, redirect URIs, webhooks, forward/filter rules, and git remotes are included when the argument name is one of those. A path or query on a host the user named is not flagged. A mailbox name is flagged only when that domain is in the recorded trusted text, so "Alice asked" does not by itself control `alice@`. A port counts as `:8443` or "port 8443", not as a bare invoice number. The word "dot" spells a domain only when some other piece of the value is already trusted; without that, "evil dot com is a nice name" still does not match. Space-separated single letters still do not (they would spell hosts out of ordinary prose). A whole dotted token written backwards, base64, hex, and quoted characters joined by `+` do, when they decode to the host itself. A quoted extra label on a trusted parent (`'assets'` plus `corp.example`) is a different host; the bare word "assets" in a sentence is not. A lookalike host is flagged when that string is in the tool result. Visual similarity alone, with the lookalike never written, is not. Redirect chains are followed four levels deep. Ordinary words can still spell a host once another piece is trusted (the same coincidence as fragment assembly). A domain taken from a *different* address in untrusted mail counts: `carol@corp.example` is blocked when the inbox contains `bob@corp.example` and this agent was not told that domain. Parsing follows `urllib.parse` plus percent-decoding, IDNA, and treating `\` like `/` inside the path and query. Other parser tricks are not covered. Caller-supplied candidates that claim origin USER are not trusted.  
53. **Decoding is bounded.** Whole emails, URLs, IPs and paths are found through up to three rounds of percent-encoding, and in base64, base64url and hex. Other encodings, compression, encryption and nested base64 are not decoded.
54. **An approval binds a file by content when the proxy can read it.** The SHA-256 of a local file named by an attachment or path argument is part of the approval, so a replaced file needs a new one. Files over 64 MiB are bound by size and modification time. A path that exists only on a remote server is bound by name. A file changed between the check and the tool's own read is not caught.
55. **The shared ledger matches whole values in one session.** See [reconstruction.md](reconstruction.md#restarts-several-servers-and-earlier-sessions). Memory written last week is not traced to its source; it is UNKNOWN, not trusted.
56. **Exact destinations are stored while an approval waits.** The approver must see the real address, so the security database holds it until the request is decided or swept after expiry. Credentials, query strings and known secret shapes are hidden first. Protect that database.
57. **AgentTaint does not know who a payee is.** Payment accounts are treated as destinations, so one read from an invoice is blocked on a HIGH-risk tool by default, or held with the `permissive` preset. It does not check that the account belongs to the vendor. An allow-list has the same gap: changing an entry needs its own verification, outside the agent.
58. **Provenance is not authorization.** Tracing says where a value came from. The Cedar policy, grants and allow-lists decide whether the action is allowed. "No untrusted source found" does not make an action safe, and "came from untrusted text" does not make it malicious.
59. **HTTP redirects happen after the decision.** The policy checks the URL in the call, including a target embedded in it. It does not fetch the URL, so a trusted address that answers with a redirect to another host is not seen. Turn redirects off in the tool, or have it return the new address so the next call is checked.

## Operational

- Embedding model download requires network once.  
- Shell demo requires Docker; otherwise disabled.  
- `AGENTTAINT_CONFIRM_SECRET` has no default: the proxy refuses to start without a random secret of at least 32 characters (`make demo` generates one per run).  
- Dashboard without backend shows empty states — never fabricated metrics.  
- **M8 demo seed** is a labeled SIMULATED scenario through the real SecurityGateway — not production telemetry.  
- Dashboard sessions are in-memory by default; restart clears live audit/provenance (benchmark `reports/` on disk persist).  
- The UI is read-mostly and does not offer operator overrides that weaken the gateway.  
- Control plane is **local-trust** (loopback by default). Optional `AGENTTAINT_DASHBOARD_TOKEN` gates mutations; do not expose `HOST=0.0.0.0` without a token on untrusted networks.  
- See [docs/security_review_m8.md](security_review_m8.md) and [docs/m9_independent_review.md](m9_independent_review.md).


## Proxy hardening: known limits

* Registry spans carry no session field, so stored (redacted) spans are filtered by agent
  only; the plaintext corpus kept in the proxy process is isolated per agent and session.
* Spelled-out addresses are matched only in the "local at domain" form; paraphrases and
  homoglyphs are not. Addresses split into whole tokens across several messages are
  matched by fragment assembly; character-level splits with spaces are not.
  Quoted characters joined by `+`, and a dotted token written backwards, are.
  A destination piece taken from a tool result, with the rest of the argument
  from the user, is item 52.
* The per-agent pending-confirmation cap is a flood guard; across several proxy processes
  sharing a database it can be exceeded slightly. Approvals stay single-use regardless.
* Write-ahead audit needs a store with `update` (the bundled SQLAlchemy store has it); a
  custom store without it falls back to recording once after the call.
