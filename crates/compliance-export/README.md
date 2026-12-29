# agent-os-compliance-export

Signed bundles for auditors: both logs, the policies that decisions were made under, and the events in two formats that SIEMs read. `agenttaint-gateway export` makes one, `agenttaint-verify-bundle` checks it with only the public keys.

A bundle is a folder; [VERIFY.md](src/VERIFY.md), which is part of it, lists the files. It always holds the whole logs, because a part of a hash chain does not show what was left out. `events.cef` is Common Event Format and `events.ndjson` Elastic Common Schema. Both are derived from the logs and derived again to verify them, so neither can say something else than the logs. CEF fields are cut at the length the standard allows; `event.original` in the other file has the whole record.

Receipts of anchors come along as `audit.log.anchors`. The bundle verifier only checks that they are unchanged and belong to checkpoints in it; `agenttaint-verify` checks them against the witness and the timestamp authority.

Policies are listed by digest. Their text is not in the log, and so not in the bundle.

- **Contract version:** `ContractVersion::CURRENT`
- **Invariants:** the offline part of 7, for bundles.
- **Depends on:** `contracts` and `audit-log`
- **Test:** `cargo test -p agent-os-compliance-export`
