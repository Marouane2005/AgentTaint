# Conformance corpus

Language-neutral cases that every engine and SDK must agree on. `cargo test -p agent-os-gateway --test conformance` runs all of them against the Rust gateway, and `sdks/python/tests/test_conformance.py` does the same from Python, `sdks/typescript/test/conformance.test.ts` from TypeScript, and `sdks/go/conformance_test.go` from Go.

What the installed programs do not offer, such as labels of single pieces or broken components, a harness gets from `cargo run -p agent-os-gateway --example conformance_driver`: one JSON job per line, one answer per line.

| File | Checks |
|---|---|
| `fixtures/taint_propagation.json` | The label and taint of individual sub-spans. |
| `fixtures/partial_argument.json` | Attacks that control one part of an argument. |
| `fixtures/bypass_challenge.json` | Attempts to get past the checks, most of which once succeeded. [Try to add one](../docs/SECURITY_REVIEW.md#the-bypass-challenge). |
| `fixtures/benign.json` | Ordinary work that must stay possible. |
| `fixtures/fail_closed.json` | Broken components and unreadable input. |
| `fixtures/audit_tamper.json` | Edits to a stored audit log. |
| `fixtures/contracts.json` | Samples of every contract. Reading and writing one must give the same JSON, and version 2.0 must be refused. |
| `fixtures/compatibility.json` | What clients and gateways say to each other over their sockets, and which versions they accept from each other. |
| `stored/1.5` | Configuration, audit log and recording of a gateway with contract version 1.5. Later ones have to read them. Never edited. |

The decision cases of the Python AgentTaint are in [`compat/agenttaint-python`](../compat/agenttaint-python/README.md).

## Decision cases

`context` is what the session saw first: `user` text is trusted, `tool` text is not. The action is one of `call` (an MCP tool call), `http`, `redirect`, or `workspace` (a command or file access, with paths relative to an empty workspace). `expect` lists the verdict for the `strict`, `balanced` and `permissive` presets, in that order. `because` names sub-span roles that must appear in the evidence.

Tools use the risk tiers of the starter configuration. A tool that is not in it counts as high risk.

## Audit cases

The harness writes a log of ten events with a checkpoint every four, applies `edits` to its files and verifies it. Lines count from 0. `error` is part of the expected message, or `null` for an intact log.
