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
| `events.cef` | Both logs in Common Event Format. |
| `events.ndjson` | Both logs in Elastic Common Schema, one JSON document per line. `event.original` is the line of the log. |
| `manifest.json` | Digests of the files, the size and time span of the logs, and the digest of every policy that decisions were made under. |

A bundle shows the logs as they were when it was made. If you kept a line of `audit.log.checkpoints` from an earlier bundle, this shows whether history was rewritten since:

```sh
agenttaint-verify audit.log --public-key log.pub --anchor earlier-checkpoint.json
```

The logs contain addresses, paths, recipients and commands in clear text. Keep the bundle confidential.
