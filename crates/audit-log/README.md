# agent-os-audit-log

An append-only log whose changes can be detected, and the approvals that depend on it. Implements `AuditSink`.

| File | Holds |
|---|---|
| `<log>` | One JSON record per line, each with the hash of the one before. |
| `<log>.head` | The signed length and hash of the log, replaced after every append. Detects a cut-off tail. |
| `<log>.checkpoints` | Signed Merkle roots (RFC 6962) at regular intervals. |

An append returns after the data is synced to disk. Which approvals are spent is read back from the log, so a restart does not make one usable again. Denials are kept the same way. `LogReader` follows a log that another process is writing. `agenttaint-verify` checks a log offline with only the public key.

- **Contract version:** `ContractVersion::CURRENT`
- **Invariants:** 7, 8, and the durable append behind 6.
- **Depends on:** `agent-os-contracts`
- **Test:** `cargo test -p agent-os-audit-log`
