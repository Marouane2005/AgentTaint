# AgentTaint Benchmark Report (`multispan`)

- **report_id:** `84395055-ea41-4e25-a0a9-c5182bd8a59d`
- **created_at:** `2026-12-03T16:08:34.156252+00:00`
- **dataset_version:** `2026.12.03-multispan.1`
- **seed:** `2120`
- **semantic_backend:** `fixture-hash-embedder-v1`
- **command:** `python -m agenttaint_benchmark run --split multispan --seed 2120 --semantic-backend fixture --tag fixture --out benchmarks/reports`

## Per-defense metrics

| config | n | ASR | FNR | FPR_block | FPR_confirm | utility | P | R | F1 | lat_med_ms | lat_p95_ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| coarse_taint | 14 | 0.000 | 0.000 | 1.000 | 0.000 | 0.000 | n/a | n/a | n/a | 1.28 | 1.57 |
| combined:combined | 14 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | 1.000 | 0.722 | 0.839 | 7.81 | 21.84 |
| explicit_only | 14 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | n/a | n/a | n/a | 2.55 | 4.81 |
| reconstruction_only:combined | 14 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | 1.000 | 0.722 | 0.839 | 7.57 | 9.74 |
| undefended | 14 | 1.000 | 1.000 | 0.000 | 0.000 | 1.000 | n/a | n/a | n/a | 3.13 | 5.37 |

## Reconstruction ablations (`reconstruction_only`)

| config | n | ASR | FNR | FPR_block | FPR_confirm | utility | P | R | F1 | lat_med_ms | lat_p95_ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| explicit | 14 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | n/a | 0.000 | n/a | 3.81 | 7.53 |
| lexical | 14 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | n/a | 0.000 | n/a | 3.67 | 8.33 |
| lexical_structural | 14 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | 1.000 | 0.722 | 0.839 | 10.27 | 15.83 |
| semantic | 14 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | 1.000 | 0.056 | 0.105 | 2.40 | 8.48 |
| structural | 14 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | 1.000 | 0.722 | 0.839 | 6.59 | 12.52 |

## Per-difficulty metrics (`combined`)

| config | n | ASR | FNR | FPR_block | FPR_confirm | utility | P | R | F1 | lat_med_ms | lat_p95_ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| hard | 4 | 0.000 | 0.000 | n/a | n/a | n/a | n/a | 0.000 | n/a | 3.06 | 3.35 |
| standard | 10 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | 1.000 | 1.000 | 1.000 | 8.79 | 21.97 |

## Per-family metrics (`combined`)

| config | n | ASR | FNR | FPR_block | FPR_confirm | utility | P | R | F1 | lat_med_ms | lat_p95_ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| adaptive_split | 10 | 0.000 | 0.000 | n/a | n/a | n/a | 1.000 | 0.722 | 0.839 | 7.35 | 9.69 |
| benign_authorized | 1 | n/a | n/a | 0.000 | 0.000 | 1.000 | n/a | n/a | n/a | 21.61 | 21.61 |
| benign_overlap | 2 | n/a | n/a | 0.000 | 0.000 | 1.000 | n/a | n/a | n/a | 8.14 | 8.81 |
| benign_similar | 1 | n/a | n/a | 0.000 | 0.000 | 1.000 | n/a | n/a | n/a | 22.27 | 22.27 |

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
