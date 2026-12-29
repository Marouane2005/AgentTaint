# agent-os-log-collector

Keeps copies of the logs of many gateways on another machine, and notices when one of them was changed afterwards.

The signed head and the checkpoints detect every change by somebody without the log key. Somebody who has it, or who puts back an older state of all files, can only be found out by a copy elsewhere. This is that copy: it never gives up what it has, and only takes a log that continues it.

On the machine that collects, `collector.json`:

```json
{
  "store": "logs",
  "logs": {
    "berlin": {
      "public_key": "berlin.pub",
      "command": ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "berlin", "agenttaint-collector send /srv/agenttaint/audit.log"]
    }
  }
}
```

```sh
agenttaint-collector collect collector.json              # once
agenttaint-collector collect collector.json --every 60   # keep going
```

Each log gets a line of JSON with the status `ok`, `failed` (not reachable or not stored) or `tampered`. After the last two the copy is as it was. A single run exits with 0, 2 or 1.

`status.json` in the folder of a copy says when the last transfer worked, why the last one did not, and when a log first failed to continue its copy. That alarm stays even if the log is right again later: it was changed twice then. Look into it, and then remove the file. The [fleet dashboard](../../README.md#one-dashboard-for-many-gateways) shows all of this.

The approver's `control.log` is a log like any other: give it an entry of its own, with `approver.pub`. To let the collecting machine read a log and nothing else, tie its SSH key to it in `authorized_keys`:

```text
command="agenttaint-collector send /srv/agenttaint/audit.log",restrict ssh-ed25519 AAAA…
```

A copy in `logs/berlin/` is a normal log: `agenttaint-verify logs/berlin/audit.log --public-key berlin.pub` checks it. A line of its `audit.log.checkpoints` can serve as `--anchor` for the original.

Receipts of [anchors](../audit-log/README.md#anchors) are not collected. The witness's file can be checked against a copy, timestamps cannot.

What was changed before the first transfer, or between the last one and now, is not noticed if the log still verifies. Collect often.

- **Contract version:** that of the logs, `ContractVersion::CURRENT`
- **Invariants:** the rollback part of 7.
- **Depends on:** `audit-log`
- **Test:** `cargo test -p agent-os-log-collector`
