# agent-os-taint-engine

Remembers what a session read and works out where each part of an action's arguments came from. Implements `TaintAnalyzer`.

| Module | Does |
|---|---|
| `registry` | Stores observed text in every reading: as written, decoded, de-obfuscated. |
| `canon` | Canonical URLs, hosts, paths and text. |
| `shell` | Splits a command line the way a shell would. |
| `structure` | Splits any argument into sub-spans and marks the critical ones. |
| `assembly` | Finds destinations that untrusted text spells out in pieces. |
| `trust` | Matches against the user's text and the operator's allowlist. |

Matching is liberal for taint and exact for trust, so a doubtful match can only make an action more suspicious.

- **Contract version:** `ContractVersion::CURRENT`
- **Invariants:** 3, 4, and the critical sub-spans behind 5.
- **Depends on:** `agent-os-contracts`
- **Test:** `cargo test -p agent-os-taint-engine`
