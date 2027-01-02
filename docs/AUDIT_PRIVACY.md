# What the audit log says, and to whom

An approver has to see where a message goes, so by default the audit log has destinations, commands, paths and short excerpts in clear text. With `privacy` in `agenttaint.json`, only somebody with a key can read them. The log can still be verified, anchored, collected, exported and replayed.

## Turn it on

```sh
agenttaint-gateway audit-key init demo/audit.keys
```

```json
"privacy": {"mode": "encrypt", "keys": "audit.keys"}
```

| `mode` | In the log | Who gets the text back |
| --- | --- | --- |
| left out | Clear text | Everybody who has the log |
| `hash` | Keyed hashes | Nobody, except for [journaled calls](#journaled-calls) |
| `encrypt` | Keyed hashes, and next to them the whole event encrypted | Whoever has the keys |

Use `encrypt` where people approve held actions. **With `hash`, a held action can be denied but not approved**, because nobody can see what they would agree to.

It counts for new events from the next start on. An existing log simply continues; what is in it already stays as it is, in clear text, and stays readable. To get rid of that, start with a new log. The mode can be changed at any start. To turn protection off again, start a new log as well: a gateway without keys does not go on with a protected one.

The path of `keys` is relative to the configuration. The file belongs outside the workspace and is refused inside of it. Do not keep it with the log or its backups. The dashboard and the approver's commands read the same configuration, so whoever runs them has to be able to read the file.

A `recording` has everything the agent read and wrote. With `privacy`, in either mode, it is encrypted as a whole, because a replay needs the text.

`agenttaint-gateway simulate` and `lsp` log nothing. They take the keys from the configuration, and stop if one is missing. What they print is in clear text.

### Journaled calls

With [`rewind`](REWIND_LAYER.md), the log has an event for every step of a call. These are encrypted in both modes as well. After a crash, the gateway and the operator need the business key, the amounts and the hashes of what was sent and answered, and nobody could settle a call from keyed hashes. So with `hash`, whoever has the keys can read business keys, JSON-RPC ids, amounts and the operators' notes, but still no arguments or results, which the journal never has.

The commands under `agenttaint-gateway rewind`, and `capability usage`, take the keys from the configuration, and stop if one is missing.

## What stays readable

Everything that is not in this list is hidden, also what a later version adds.

- When something happened, in which session, by which agent, and what kind of event it was.
- Names of tools, arguments and fields, and the kind of an argument, such as `recipient`. A name has letters, digits and `_ - . / : #`, and at most 256 of them. Anything else in place of a name is hashed.
- The verdict, its reason, the rules that matched, and which part of which argument was tainted.
- Whether content was trusted, and its size.
- Capabilities, agents that were started, approvals, denials, stops and changes of the policy.
- What was reserved and used of the budgets for tokens, money and network bytes.
- Exit codes, durations and limits of commands, and which system calls a sandbox refused. Of the files that commands used: how far each was trusted. Not their names or digests.
- Of a journaled call: its tool and id, each step, how far its business key can be trusted, and what an operator decided on which kind of evidence. Not the business key, the JSON-RPC id, amounts, notes, or hashes of arguments and answers.

This is what a hidden recipient looks like:

```json
"to": {"kind": "recipient", "value": "hmac-sha256:19dde017ee08068db6b9985c1ee104f8bd35ff55b938574dcc6bb5df10c37839"}
```

Equal values have equal hashes in the whole log, as long as the key is the same. Digests that would let somebody check a guess, such as `action_digest`, `decision_id` and the SHA-256 of content, are keyed as well. The approver's `control.log` has names of people and what they did, but no arguments of agents, and is not protected.

An event grows. A held message of 1.8 KB in clear text takes 2.2 KB with `hash` and 4.2 KB with `encrypt`.

## Read and search

```sh
agenttaint-gateway reveal audit.log --public-key log.pub --keys audit.keys
echo 'bob@corp.example' | agenttaint-gateway audit-key hash audit.keys
```

`reveal` verifies the log and then prints its events, one JSON object per line. It stops at the first that does not open. With `hash`, all but journaled calls still have hashes. `audit-key hash` prints what stands for a value under each key, to look for it in a log, a bundle or a SIEM.

The dashboard shows what `encrypt` hid to everybody with a role, and searching works as before. The fleet page does so for gateways with `log_keys`. Where there are only hashes, a search finds a value that is given in full. Without the keys, the fleet page shows only the readable part, and there too an action it does not show can only be denied.

`agenttaint-verify`, the collector, the anchors and compliance bundles need no keys. A bundle has the log as it is, so an auditor gets the text only if you give them the keys or the output of `reveal`.

## Change a key

```sh
agenttaint-gateway audit-key rotate demo/audit.keys
```

This adds a line to the file. From its next start on, a gateway uses the new key; the earlier ones open what is older. What was denied stays denied, and held actions can still be answered. Two things start anew, because a value has another hash under another key:

- Values before and after the change cannot be matched by their hashes, except by `audit-key hash` and the fleet page's search, which try every key.
- The count of how often an agent repeated the same action.

Copy the file to wherever the log is read, such as the fleet page. The dashboard and the fleet page read it when they start, so start them again as well. Until then, the dashboard reports the log as broken at the first event with the new key, and the fleet page hides what it cannot open.

If a key got out, changing it protects only what comes later. Whoever has the old key and a copy of the log can read that copy.

## Remove a key

Without its key, encrypted text is gone, in every copy of the log. That is a way to delete it without touching the log, which still verifies:

1. Let the sessions end and stop the gateway.
2. Name new files for `audit_log` and `recording`, and a new, empty `approvals_dir`. As with any new log, denials and used budgets are not carried over, and [roles](UPGRADING.md#to-a-new-major-version) have to be given again.
3. Run `audit-key rotate` and start.
4. When the old log may no longer be readable, delete its lines from every copy of the key file, backups included.

If a line is removed while the log is still in use, the gateway does not start.

## When something is wrong

| What | Then |
| --- | --- |
| The key file is missing, empty, cut off, or has a line that is no key | Gateway, dashboard, approver's commands and fleet page do not start, or refuse |
| A key that the log or the recording needs is not in it | The same. The error names the event and the id of the key |
| `privacy` was removed from the configuration, but the log is protected | The gateway does not start |
| An encrypted event does not open although the key is there | The same, and the pages report the log as broken |
| An event cannot be protected | It is not logged, so the action is not released |

A gateway has to read its log at the start to know what was denied, approved and used up. That is why it does not go on without the keys.

## What this protects from

| Somebody has | They learn |
| --- | --- |
| The log, a backup, the collector's copy or a compliance bundle, and no key | What is [readable](#what-stays-readable), and which hidden values are equal |
| A recording and no key | How many requests there were, their size and which events they led to |
| The key file as well | With `encrypt`, everything. With `hash`, whether a guess is right, and what is in the recording and the journal of calls |
| The log signing key as well, but no key of this file | They can sign another history, as [without protection](THREAT_MODEL.md#known-limits), and invent an event with hashes or in clear text. They cannot change an encrypted event, move it to another place, session or time, or make one |

It does not protect from:

- **Whoever has the key file, or is root on the gateway's machine.** The gateway needs the keys while it works.
- **Matching.** Equal values look equal, how often they occur is visible, and so is a yes or no or a small number that is known from elsewhere. Whoever can make the agent use a value of their choice can see whether it occurs in the log.
- **Names.** A tool that has data in the names of its arguments or fields puts it in the log if it looks like a name.
- **Size.** The length of encrypted text shows how long the event was.
- **Other places.** Standard error, what the MCP server or a proxy logs, and what the agent keeps are not covered.
- **Loss.** Without the key file, encrypted text is gone and the gateway needs a new log. Keep a copy apart from the log.

## How it works

Every line of the key file has 32 random bytes in hex, the newest last. Keys for hashing, encryption, nonces and the id of the key are derived from them with HMAC-SHA-256. The id is in every protected event, so a wrong key cannot pass for the right one.

A protected payload has the same fields as the original, with `hmac-sha256:` and the HMAC in place of values. `privacy` in it names the mode, the key and, with `encrypt`, the original in AES-256-GCM-SIV. That is bound to the sequence number, session, time, kind and decision of the event and to its readable part, so neither can be exchanged. The nonce is an HMAC of all of that. So the same event always gives the same bytes, which lets a replay be compared with the log byte by byte, while equal texts in different events do not look alike.

The hash chain, checkpoints and anchors cover what is stored. They verify without a key, also after a key was deleted.
