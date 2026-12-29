# agent-os-audit-log

An append-only log whose changes can be detected, and the approvals that depend on it. Implements `AuditSink`.

| File | Holds |
|---|---|
| `<log>` | One JSON record per line, each with the hash of the one before. |
| `<log>.head` | The signed length and hash of the log, replaced after every append. Detects a cut-off tail. |
| `<log>.checkpoints` | Signed Merkle roots (RFC 6962) at regular intervals. |

| `<log>.anchors` | Receipts for checkpoints that somebody outside has. Only with anchors. |

An append returns after the data is synced to disk. Which approvals are spent is read back from the log, so a restart does not make one usable again. Denials are kept the same way. `LogReader` follows a log that another process is writing. `agenttaint-verify` checks a log offline with only the public key.

## Anchors

Whoever has the log key can sign another history. To notice that, `AuditLog::open_anchored` gives every checkpoint to parties outside. An `Anchor` is anything that can take one line of text for good:

| Anchor | Keeps | Finds |
|---|---|---|
| `Witness` | Every checkpoint, in a file somebody else controls | A history that was cut, rolled back, written anew or lost a checkpoint. |
| `Timestamps` | Nothing. It signs a digest and the time (RFC 3161) | A history that was signed later than it says. |

For another one, implement `name` and `submit`, and `held` if it keeps the checkpoints. `submit` must return only once the checkpoint cannot be taken back.

- **Order:** a checkpoint is on disk here, then with the anchors, then its receipt is stored. After a crash in between, it is submitted again.
- **When an anchor fails:** nothing is added to the log until it has the last checkpoint. The event that made the checkpoint due is in the log, but its append fails, so nothing is released on its strength. The anchor is asked again with an append at least 5 seconds later, or when the log is opened.
- **Opening** anchors what is in the log already, and refuses one that disagrees with what an anchor holds.

`verify_anchored`, and so `agenttaint-verify`, needs the witness's file and the authority's root certificate from their owners. From the first anchored checkpoint on, all have to be, except the last if no event follows it. A timestamp must not be more than a minute older than its checkpoint, or 10 minutes younger (`--max-delay`).

Accepted timestamps: SHA-256 digests, signed with RSA (PKCS #1, from 2048 bits) or ECDSA (P-256, P-384, P-521) and SHA-2. The token has to name its certificate, which has to be for timestamps only, lead to a given root, and be valid at the time of the timestamp. Revocation is not checked. RSA-PSS and Ed25519 are refused.

`tests/timestamped/make.py` makes the timestamps of the tests with `openssl`.

- **Contract version:** `ContractVersion::CURRENT`
- **Invariants:** 2 for anchors, 7, 8, and the durable append behind 6.
- **Depends on:** `agent-os-contracts`
- **Test:** `cargo test -p agent-os-audit-log`
