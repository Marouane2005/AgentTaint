# Policy presets

Ready policy files for `policy.file` in `agenttaint.yaml` (or `agenttaint init --preset
<name>`). All three use the Cedar engine and the same trust registry.

| preset | untrusted influence on a HIGH call | UNKNOWN provenance on a HIGH call | MEDIUM sink after untrusted content | trusted-value coverage |
|---|---|---|---|---|
| `strict` | BLOCK | BLOCK | BLOCK | off |
| default (`policies/provenance_policy.yaml`) | BLOCK | CONFIRM | CONFIRM | off |
| `balanced` | BLOCK | CONFIRM | CONFIRM, or ALLOW when every authority value exactly matches a trusted source | on |
| `permissive` | CONFIRM | CONFIRM | CONFIRM, or ALLOW as in balanced | on |

No preset ALLOWs a call with untrusted influence on its arguments without a human
approval (with `permissive`, that approval is the only protection: a reviewer who approves
every request gets no protection at all), and every preset keeps the registry-unavailable fail-closed rule, the denylist
and blocked recipients. Measured effect on the AgentDojo ground-truth replay:
[docs/external_results_agentdojo.md](../../docs/external_results_agentdojo.md#policy-presets-on-the-replay-subset).
Trusted values: [docs/configuration.md](../../docs/configuration.md#trusted-values-allow_trusted_authority-trusted_values).
