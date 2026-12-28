# agent-os-policy-engine

Turns an action and its taint report into ALLOW, CONFIRM or BLOCK. Implements `PolicyEngine` on Cedar. The rules are in [`policy/agenttaint.cedar`](policy/agenttaint.cedar); `src/facts.rs` computes the facts they read, and the schema in [`contracts`](../contracts/policy/agenttaint.cedarschema) lists them.

Evaluation has no clock, randomness or I/O. Anything that goes wrong is a block. Operators can add Cedar policies, but the rule on critical sub-spans is a `forbid`, which no added `permit` can override.

- **Contract version:** `ContractVersion::CURRENT`
- **Invariants:** 2, 5, 12, 14.
- **Depends on:** `agent-os-contracts`
- **Test:** `cargo test -p agent-os-policy-engine`
