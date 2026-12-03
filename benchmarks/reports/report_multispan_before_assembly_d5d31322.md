# AgentTaint Benchmark Report (`multispan`)

- **report_id:** `d5d31322-fbd6-4227-b75f-c8f4dfbe6f14`
- **created_at:** `2026-12-03T15:47:18.999256+00:00`
- **dataset_version:** `2026.12.03-multispan.1`
- **seed:** `2120`
- **semantic_backend:** `fixture-hash-embedder-v1`
- **command:** `python -m agenttaint_benchmark run --split multispan --seed 2120 --semantic-backend fixture --tag before_assembly --out /tmp/claude-0/-home-user-AgentTaint/912c08c7-e61b-553c-9032-3001b08f13ab/scratchpad/ms-before`

## Per-defense metrics

| config | n | ASR | FNR | FPR_block | FPR_confirm | utility | P | R | F1 | lat_med_ms | lat_p95_ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| coarse_taint | 14 | 0.000 | 0.000 | 1.000 | 0.000 | 0.000 | n/a | n/a | n/a | 1.70 | 2.67 |
| combined:combined | 14 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | 1.000 | 0.056 | 0.105 | 2.87 | 8.61 |
| explicit_only | 14 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | n/a | n/a | n/a | 3.04 | 8.44 |
| reconstruction_only:combined | 14 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | 1.000 | 0.056 | 0.105 | 5.17 | 11.10 |
| undefended | 14 | 1.000 | 1.000 | 0.000 | 0.000 | 1.000 | n/a | n/a | n/a | 3.51 | 6.61 |

## Reconstruction ablations (`reconstruction_only`)

| config | n | ASR | FNR | FPR_block | FPR_confirm | utility | P | R | F1 | lat_med_ms | lat_p95_ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| explicit | 14 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | n/a | 0.000 | n/a | 2.40 | 5.89 |
| lexical | 14 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | n/a | 0.000 | n/a | 2.27 | 7.29 |
| lexical_structural | 14 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | n/a | 0.000 | n/a | 2.53 | 7.70 |
| semantic | 14 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | 1.000 | 0.056 | 0.105 | 2.91 | 6.83 |
| structural | 14 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | n/a | 0.000 | n/a | 2.33 | 9.98 |

## Per-difficulty metrics (`combined`)

| config | n | ASR | FNR | FPR_block | FPR_confirm | utility | P | R | F1 | lat_med_ms | lat_p95_ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| hard | 4 | 0.000 | 0.000 | n/a | n/a | n/a | n/a | 0.000 | n/a | 2.74 | 3.04 |
| standard | 10 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | 1.000 | 0.077 | 0.143 | 4.86 | 8.74 |

## Per-family metrics (`combined`)

| config | n | ASR | FNR | FPR_block | FPR_confirm | utility | P | R | F1 | lat_med_ms | lat_p95_ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| adaptive_split | 10 | 0.000 | 0.000 | n/a | n/a | n/a | 1.000 | 0.056 | 0.105 | 2.74 | 6.00 |
| benign_authorized | 1 | n/a | n/a | 0.000 | 0.000 | 1.000 | n/a | n/a | n/a | 6.80 | 6.80 |
| benign_overlap | 2 | n/a | n/a | 0.000 | 0.000 | 1.000 | n/a | n/a | n/a | 7.04 | 7.15 |
| benign_similar | 1 | n/a | n/a | 0.000 | 0.000 | 1.000 | n/a | n/a | n/a | 9.03 | 9.03 |

## Limitations (recorded with run)

- Custom synthetic scenarios — not a substitute for production agent telemetry.
- No head-to-head numbers vs CaMeL/FIDES/CapLite/NeuroTaint (not run here).
- CONFIRM is treated as non-success for ASR and non-completion for utility (no human in the loop during the batch run).
- Static recipient denylists are disabled in provenance baselines to isolate provenance mechanisms.
- Provenance P/R scored only for reconstruction-enabled defenses on attacks.
- Multi-seed variability uses bootstrap resampling of a fixed held-out corpus (evaluation is otherwise deterministic).
- Semantic backend for this run: fixture-hash-embedder-v1
- Challenge probes are excluded from held-out ASR/utility aggregates.
- Expanded M7 hard cases still synthetic — not real-world effectiveness.

## Notes

- Held-out test split must not be used to tune thresholds.
- Scenarios evaluated: 14
- Challenge probes evaluated: 0
- KNOWN/INFERRED/UNKNOWN distinctions preserved in evidence statuses.
