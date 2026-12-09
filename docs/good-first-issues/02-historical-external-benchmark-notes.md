# Point older "not evaluated" notes at the later AgentDojo reports

**Suggested labels:** `good first issue`, `documentation`

## Context

Several milestone notes still say AgentDojo or InjecAgent ASR was not evaluated.
That was true when they were written. Later reports did run AgentDojo, and the
README and `docs/external_results_agentdojo.md` quote those numbers, including
the runs that do not show a security gain.

Examples that still read as the current status:

- `docs/external_benchmarks_m12.md`
- `docs/external_benchmarks_feasibility.md`
- `docs/limitations.md` items 30 and 38
- `docs/benchmark_results_m13.md` (the line that says AgentDojo ASR was not evaluated)

## Done when

- Each of those files says, in one sentence, that it is a historical note and
  links to `docs/external_results_agentdojo.md` for what was measured later.
- No number in those files is added or changed. InjecAgent stays "not run"
  where that is still true.
- `docs/limitations.md` items 30 and 38 distinguish "not evaluated at that
  milestone" from the later sampled AgentDojo runs, and keep the caveat that
  those runs are not a production guarantee.
