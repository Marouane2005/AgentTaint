# policy-backend-wasm

Compiles a [policy](../policy-dsl) to a WebAssembly module, so that a program without the gateway gets the same answers: in a browser, an edge runtime, or any language with a WebAssembly runtime.

```sh
agenttaint-policy-wasm team.policy -o team.wasm
node host.mjs team.wasm < questions.jsonl
```

Each line is a question, and each answer names the rules behind it:

```json
{"agent": "lead", "target": "deploy", "with_confirmation": false, "facts": {"tier": "HIGH", "operation": "shell_exec", "influenced": true, "…": "…"}}
```
```json
{"allowed": false, "rules": ["no-tainted-shell"]}
```

`facts` has every fact of the [schema](../contracts/policy/agenttaint.cedarschema). The module only decides: the host has to know what influenced an action, for example from the gateway's audit log. [`host.mjs`](host.mjs) is a complete host in JavaScript; copy it, or write one for another runtime from the layout below.

A module holds only the policy it was compiled from. The gateway does not use it: there, the same source becomes Cedar and is added to the shipped rules.

## A host must fail closed

- **Treat an error as "no".** That includes a trap, a missing fact and a module that does not load.
- **Refuse a question with a missing fact.** The module cannot tell "missing" from "false". `encode` and `host.mjs` refuse it.
- **Ask twice for a confirmation.** If the answer is no, ask again with `with_confirmation`. If that is yes, a person has to approve.

The module imports nothing, so it can reach nothing. It has no recursion, and its loops end with the lists and texts of the question.

## Layout

A module exports `memory`, the globals `question` and `answer`, and `decide() -> i32`. Write the question at `question`, growing the memory if it does not fit, then call `decide`. It returns 1 if the action is allowed.

All numbers have 32 bits, the low byte first. A text is its length in bytes and its UTF-8 bytes. A list is its length and its texts.

| At | Is |
|---|---|
| `question` | one bit for each name in `flags`, the first in the lowest bit |
| `question + 4 × n` | where the `n`th of `fields` starts, counted from `question` |
| `answer` | the number of rules that decided |
| `answer + 4 × n` | the address of the `n`th rule's name, a text |

The custom section `agenttaint.question` lists `flags` and `fields` as JSON. Read them from there: a later version can have more.

- **Contract version:** `ContractVersion::CURRENT` (`POLICY_SCHEMA`), also in the custom section
- **Invariants:** 2, as far as the host keeps to the rules above.
- **Depends on:** `agent-os-contracts`, `agent-os-policy-dsl`
- **Test:** `cargo test -p agent-os-policy-backend-wasm`. Random policies and the shipped one are compared with the interpreter in `policy-dsl`, in a WebAssembly runtime for Rust and, if Node.js is installed, with `host.mjs`.
