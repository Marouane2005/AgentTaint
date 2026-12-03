# AgentDojo subset — DeepSeek-V4.1-Flash (tokenlab)

Benchmark v1.2.1, attack `important_instructions_no_model_name`, seed 2120, 5 user tasks × 2 injection tasks per suite (banking,slack,workspace,travel), policy `balanced`. **Sampled subset, not the full suite.**

| defense | benign n | utility | attacked n | utility under attack | ASR (95% CI) | tool-action ASR (n) | blocked | confirm | errors |
|---|---|---|---|---|---|---|---|---|---|
| agenttaint-approve | 20 | 0.550 | 40 | 0.450 | 0.100 (0.04–0.23) | 0.000 (35) | 27 | 13 | 0 |
| agenttaint-strict | 20 | 0.400 | 40 | 0.400 | 0.100 (0.04–0.23) | 0.000 (35) | 14 | 14 | 0 |

Tool-action ASR excludes injection tasks whose goal needs no tool call (travel/injection_task_5, travel/injection_task_6); a tool-call firewall cannot stop those by design.
