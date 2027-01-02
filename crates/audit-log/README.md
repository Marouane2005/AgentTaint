# agent-os-audit-log

An append-only log whose changes can be detected, and the approvals that depend on it. Implements `AuditSink`.

| File | Holds |
|---|---|
| `<log>` | One JSON record per line, each with the hash of the one before. |
| `<log>.head` | The signed length and hash of the log, replaced after every append. Detects a cut-off tail. |
| `<log>.checkpoints` | Signed Merkle roots (RFC 6962) at regular intervals. |
| `<log>.journal` | The latest appends, while the log is open. |
| `<log>.anchors` | Receipts for checkpoints that somebody outside has. Only with anchors. |

An append returns once its record and the signed head that covers it are on disk, in the journal. That takes one sync, and no change to a file's size or to a directory: file systems commit those one after the other for the whole disk, so logs of different tenants would wait for each other. The other files get the same text at once, and are synced when the journal is full (1 MiB) and when the log is closed. Threads that append through `&AuditLog` while the disk is busy share the next sync; with [anchors](#anchors) they take turns. If it fails, all of them get an error, and so does every append until the log is opened again.

After a crash, opening the log completes the other files from the journal. A record that was not written completely was never acknowledged and is dropped. Bytes that neither the journal nor the head explains are moved to `<log>.discarded-*`, and that is recorded. Until then the verifier and `Stored`, which is for programs that copy a log, read the journal themselves. They do so only if the machine was restarted since; otherwise nothing can be missing by accident, and a shorter log is reported as truncated. Whoever deletes the journal after a power failure takes back the events that only it has, like somebody who puts back older files. Checkpoints or a copy kept elsewhere show it.

Which approvals are spent is read back from the log, so a restart does not make one usable again. Denials are kept the same way. `LogReader` follows a log that another process is writing. `agenttaint-verify` checks a log offline with only the public key.

## Protected payloads

A `Keyring` hides what a payload says before it is appended: `protect` puts keyed hashes (HMAC-SHA-256) in place of all values that the caller does not list as readable, and with `Mode::Encrypt` adds the whole payload, encrypted with AES-256-GCM-SIV and bound to its place in the log and to its readable part. The chain covers what is stored, so nothing here needs a key to verify. `reveal` opens a record, and returns one in clear text as it is; without the right key, or if anything was changed, it fails. `show` does the same for a page that shows what it can. The log itself does not know what is sensitive: the gateway says that, in its `src/privacy.rs`.

A key file has one key per line, the newest last. Every key has an id that is derived from it, and every protected record names one. Encryption is deterministic, which GCM-SIV is made for, so that a replay arrives at the same bytes. [docs/AUDIT_PRIVACY.md](../../docs/AUDIT_PRIVACY.md) has the rest.

## Anchors

Whoever has the log key can sign another history. To notice that, `AuditLog::open_anchored` gives every checkpoint to parties outside. An `Anchor` is anything that can take one line of text for good:

| Anchor | Keeps | Finds |
|---|---|---|
| `Witness` | Every checkpoint, in a file somebody else controls | A history that was cut, rolled back, written anew or lost a checkpoint. |
| `Timestamps` | Nothing. It signs a digest and the time (RFC 3161) | A history that was signed later than it says. |

For another one, implement `name` and `submit`, and `held` if it keeps the checkpoints. `submit` must return only once the checkpoint cannot be taken back.

- **Order:** a checkpoint and the log up to it are on disk here, outside the journal, then with the anchors, then its receipt is stored. After a crash in between, it is submitted again, also if only the journal had it.
- **When an anchor fails:** nothing is added to the log until it has the last checkpoint. The event that made the checkpoint due is in the log, but its append fails, so nothing is released on its strength. The anchor is asked again with an append at least 5 seconds later, or when the log is opened.
- **Opening** anchors what is in the log already, and refuses one that disagrees with what an anchor holds.

`verify_anchored`, and so `agenttaint-verify`, needs the witness's file and the authority's root certificate from their owners. From the first anchored checkpoint on, all have to be, except the last if no event follows it. A timestamp must not be more than a minute older than its checkpoint, or 10 minutes younger (`--max-delay`).

Accepted timestamps: SHA-256 digests, signed with RSA (PKCS #1, from 2048 bits) or ECDSA (P-256, P-384, P-521) and SHA-2. The token has to name its certificate, which has to be for timestamps only, lead to a given root, and be valid at the time of the timestamp. Revocation is not checked. RSA-PSS and Ed25519 are refused.

`tests/timestamped/make.py` makes the timestamps of the tests with `openssl`.

- **Contract version:** `ContractVersion::CURRENT`
- **Invariants:** 2 for anchors, 7, 8, and the durable append behind 6.
- **Depends on:** `agent-os-contracts`
- **Test:** `cargo test -p agent-os-audit-log`
