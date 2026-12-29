# agent-os-audit-log

An append-only log whose changes can be detected, and the approvals that depend on it. Implements `AuditSink`.

| File | Holds |
|---|---|
| `<log>` | One JSON record per line, each with the hash of the one before. |
| `<log>.head` | The signed length and hash of the log, replaced after every append. Detects a cut-off tail. |
| `<log>.checkpoints` | Signed Merkle roots (RFC 6962) at regular intervals. |
| `<log>.journal` | The latest appends, while the log is open. |

An append returns once its record and the signed head that covers it are on disk, in the journal. That takes one sync, and no change to a file's size or to a directory: file systems commit those one after the other for the whole disk, so logs of different tenants would wait for each other. The other files get the same text at once, and are synced when the journal is full (1 MiB) and when the log is closed. Threads that append through `&AuditLog` while the disk is busy share the next sync. If it fails, all of them get an error, and so does every append until the log is opened again.

After a crash, opening the log completes the other files from the journal. A record that was not written completely was never acknowledged and is dropped. Bytes that neither the journal nor the head explains are moved to `<log>.discarded-*`, and that is recorded. Until then the verifier and `Stored`, which is for programs that copy a log, read the journal themselves. They do so only if the machine was restarted since; otherwise nothing can be missing by accident, and a shorter log is reported as truncated. Whoever deletes the journal after a power failure takes back the events that only it has, like somebody who puts back older files. Checkpoints or a copy kept elsewhere show it.

Which approvals are spent is read back from the log, so a restart does not make one usable again. Denials are kept the same way. `LogReader` follows a log that another process is writing. `agenttaint-verify` checks a log offline with only the public key.

- **Contract version:** `ContractVersion::CURRENT`
- **Invariants:** 7, 8, and the durable append behind 6.
- **Depends on:** `agent-os-contracts`
- **Test:** `cargo test -p agent-os-audit-log`
