# How to check this bundle

You need two public keys: `approver.pub` and `log.pub`. Get them from the organisation in a way you trust, and not together with this bundle. Whoever could replace both the bundle and the keys could make up everything in it.

```sh
agenttaint-verify-bundle . --approver-public-key approver.pub --log-public-key log.pub
```

This needs no network and exits with 0 only if

- `manifest.json` is signed by the approver, and every file is there, unchanged, with nothing added,
- both logs are complete and unchanged up to their signed end,
- the summary in the manifest and the two event files say exactly what the logs say.

| File | Holds |
| --- | --- |
| `audit.log` | Every decision of the gateway, one JSON record per line. Signed with the log key. |
| `control.log` | What people approved, denied, stopped and changed. Signed with the approver's key. |
| `*.head`, `*.checkpoints` | The signed end of each log, and signed Merkle roots over its events. |
| `audit.log.anchors` | If the log is anchored: receipts of the witness and the timestamp authority for its checkpoints. |
| `events.cef` | Both logs in Common Event Format. |
| `events.ndjson` | Both logs in Elastic Common Schema, one JSON document per line. `event.original` is the line of the log. |
| `manifest.json` | Digests of the files, the size and time span of the logs, and the digest of every policy that decisions were made under. |

A bundle shows the logs as they were when it was made. If you kept a line of `audit.log.checkpoints` from an earlier bundle, this shows whether history was rewritten since:

```sh
agenttaint-verify audit.log --public-key log.pub --anchor earlier-checkpoint.json
```

If there is an `audit.log.anchors`, parties outside the gateway know the checkpoints. Get the witness's file from whoever controls it, and the root certificate from the timestamp authority, not from whoever gave you the bundle. This finds a history that was written anew, even with the right key:

```sh
agenttaint-verify audit.log --public-key log.pub --witness witness.txt --timestamp-ca authority.pem
```

Events after the last anchored checkpoint, whose number it prints, are vouched for by the log key alone.

The logs contain addresses, paths, recipients and commands, in clear text unless an event has a field `privacy`: then they are replaced by keyed hashes (`hmac-sha256:…`), or are encrypted as well. Everything above verifies without the keys. Keep the bundle confidential.
