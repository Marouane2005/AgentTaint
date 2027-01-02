# The REWIND layer

The policy decides whether a call may be made. It cannot say what became of the call when the gateway, the server or the connection ended before the answer arrived: a payment may have been made or not, and calling again may make it twice. The REWIND layer keeps a journal of the calls it covers, so that such a call is known, is never sent again on its own, and is settled by a person.

It is a port of [REWIND](https://github.com/Marouane2005/rewind) 0.6.0 (Python, commit `b3aae29`, Apache License 2.0) into the gateway. It is off unless the configuration names a contract.

## Where it sits

```text
 agent ─▶ policy decision ─▶ contract, INTENT_RECORDED ─▶ server ─▶ FORWARDED ─▶ answer ─▶ RESPONSE_OBSERVED ─▶ agent
              │ held, blocked        │ refused, or not on disk                      │ none
              ▼                      ▼                                              ▼
        nothing is sent        nothing is sent                                  IN_DOUBT
```

- It only sees a call that has a `Permit`. A call that the policy holds or blocks is not in the journal and is not sent.
- `INTENT_RECORDED` is on disk before the first byte goes to the server. If it cannot be written, the call is refused with `JOURNAL_WRITE_FAILED`.
- `FORWARDED` follows once the call was written to the server.
- `RESPONSE_OBSERVED`, with the SHA-256 of the result or error as the server sent it, is on disk before the agent sees the answer. If it cannot be written, the answer is withheld with `EVIDENCE_NOT_RECORDED`, because after a restart the call would be in doubt although somebody acted on its answer.
- A server that ends, hangs up or answers with something else than an answer leaves the call `IN_DOUBT`. The agent gets `UPSTREAM_TERMINATED`.
- `notifications/cancelled` is recorded as `CANCEL_REQUESTED` before it is passed on. The call may take effect all the same, so an answer after that is withheld and the call is in doubt.

This applies to `tools/call` through `agenttaint-gateway proxy` (stdio) and `serve` (HTTP, with answers as JSON or as an event stream). `resources/read`, the egress proxy, workspace commands, messages between agents and other interceptors are not journaled. `agenttaint-gateway evaluate`, `simulate` and `lsp` forward nothing, and so neither check a contract nor journal: a call that they let through can still be refused for its contract.

### One log

There is no second database. Each step is an event `call_journaled` in the [audit log](../crates/audit-log), in the same hash chain, under the same signed head and checkpoints, and so in every anchor, collected copy, export and replay. An intent carries the id of the decision that let the call through. With [`privacy`](AUDIT_PRIVACY.md#journaled-calls), everything but the steps, the ids and the tool is encrypted, and the commands below need the keys. Contract version 1.9 added this kind of event; earlier logs are read as before.

`crates/rewind` has the rules, and no log. The same rules check an event before it is written and again when the log is read. A gateway with the layer does not start on a journal that breaks them.

## Configuration

```json
"rewind": { "contract": "shop.json", "scope": "tools" }
```

`contract` is relative to the configuration, and may not lie in the agent's workspace. A gateway stands in front of one server, so the setting is per server. `scope` says what happens to tools that the contract does not declare:

| `scope` | A tool in the contract | Any other tool |
|---|---|---|
| `tools` (default) | Journaled | Forwarded as without the layer |
| `server` | Journaled | Refused with `UNDECLARED_TOOL` |

Without `rewind`, nothing changes: no events, no fence file, the same messages.

### Contract

JSON, in the format of REWIND's contract version 1:

```json
{
  "contract_version": 1,
  "tenant": "acme",
  "server_name": "shop",
  "tools": [
    {
      "name": "pay",
      "operation": "create",
      "effect": "mutating",
      "verification": "verifiable",
      "mutating_unverifiable": false,
      "business_key": { "trust": "CONTRACT_DERIVED_KEY", "fields": ["order"] },
      "input_schema": { "type": "object", "required": ["order", "amount"] },
      "rules": [{ ">": [{ "var": "input.amount" }, 0] }],
      "compensation": {
        "tool": "refund",
        "arguments": { "payment": { "path": "$.output.payment" } },
        "success_rule": { "==": [{ "var": "output.status" }, "refunded"] },
        "monetary": {
          "currency_code": "EUR",
          "minor_unit_exponent": 2,
          "target_amount_path": "$.input.amount",
          "reversed_amount_path": "$.output.amount"
        }
      }
    },
    {
      "name": "refund",
      "operation": "follow_up",
      "effect": "mutating",
      "verification": "verifiable",
      "mutating_unverifiable": false,
      "business_key": { "trust": "UPSTREAM_ISSUED_ID", "fields": ["payment"] },
      "input_schema": { "type": "object", "required": ["payment"] }
    }
  ]
}
```

A call that breaks the JSON Schema (2020-12) or a rule is refused with `CONTRACT_FAILED` and not sent. Unknown fields, repeated keys, remote references and files over 256 KiB are refused when the gateway starts. The operators of `rules` are those of REWIND.

### Business keys

Every intent has a key that names the business operation, as `tenant/server/tool/key`, and says how far it can be trusted:

| `trust` | The key is |
|---|---|
| `UPSTREAM_ISSUED_ID` | An id the server gave out earlier: one field of a `follow_up` operation |
| `CONTRACT_DERIVED_KEY` | Derived from arguments that the contract names |
| `CLIENT_SUPPLIED_KEY` | The client's `params._rewind.business_op_key`, which is required |
| `CALL_ID_FALLBACK` | The JSON-RPC id. It says nothing about the operation. |

A key helps a person find the operation in the other system. It never suppresses a call and never answers one from the journal. `params._rewind` may also name a `parent_call_id` of the same session. It is taken out before the call is forwarded.

## Recovery

A gateway that starts takes the lease: it raises the epoch, writes a new random token to `AUDIT_LOG.fence` (mode 0600) and records `LEASE_TAKEN` with the token's hash. Every call that the last holder left unfinished then becomes `IN_DOUBT` (`RESTART_IN_DOUBT`). **Nothing is sent again.**

The lock on the log keeps out a second gateway. Before each write, the holder also checks that the fence still has its epoch and token and that the path still names the log it opened. If not, it writes nothing, sends no journaled call and withholds the answers of those under way.

## What the operator does

The agent has the id of a call in doubt in `error.data.call_id`, and that of an answered one in `result._meta["agenttaint/call"]`. Everything is printed as JSON.

```sh
# Beside a running gateway:
agenttaint-gateway rewind in-doubt --config agenttaint.json --log-public-key log.pub
agenttaint-gateway rewind report   --config agenttaint.json --log-public-key log.pub

# With the gateway stopped, because these take the lease:
agenttaint-gateway rewind resolve --config agenttaint.json CALL_ID \
  --decision CONFIRMED_APPLIED --evidence EXTERNALLY_RECONCILED --note "payment p-17 is in the shop"
```

1. List the calls in doubt. `unfinished` has those without an answer so far; if no gateway runs, the next start puts them into doubt.
2. Look into the other system, by the business key.
3. Record what you found:

| `--decision` | Evidence |
|---|---|
| `CONFIRMED_APPLIED`, `CONFIRMED_NOT_APPLIED` | Required: `EXTERNALLY_RECONCILED` or `RESPONSE_CONFIRMED` |
| `ACCEPTED_UNKNOWN` | None |

A resolution needs a note. It changes nothing in the server, and the call stays `IN_DOUBT`, because nobody observed it. `--supersede` replaces a resolution; the old one stays in the log and in the report.

### Undo a call

A compensation is one call of the tool that the contract names, planned and run by a person. The call must have been answered, or be resolved as `CONFIRMED_APPLIED`.

```sh
# source.json: {"input": the arguments, "result": the result as the client got it}
agenttaint-gateway rewind compensation plan --config agenttaint.json --source source.json CALL_ID
agenttaint-gateway rewind compensation run  --config agenttaint.json --source source.json COMPENSATION_ID \
  -- npx shop-server        # or --upstream https://shop.example/mcp --authorization FILE
```

- The journal has only hashes, so `source.json` brings the values, and they have to match. For a call in doubt nobody observed a result; `--attest-output` takes the operator's word for it, and the plan says so.
- `run` derives the request again and compares it with the plan. A changed contract or source is refused.
- The policy decides about it like about any call, in the session `rewind-COMPENSATION_ID`. If it is held, [approve it](../README.md#approve-a-held-call) and run the command again. With `capabilities`, `--capability` has one for that session.
- The intent is on disk before the request is sent, and it is sent once. The plan cannot be run again, and the call cannot get another one unless that one failed.
- The answer is verified with `success_rule` and the amounts. `run` exits with 0 if all was reversed, with 1 if it was sent and that is not so or not known, and with 2 if nothing was sent.

| Outcome | Then |
|---|---|
| `COMPLETE` | Done. |
| `PARTIAL` | `compensation supplement --amount-minor N` records what was reversed by other means, until it is `EFFECTIVELY_COMPLETE`. |
| `FAILED`, `PARTIAL_NON_MONETARY` | Nothing is done on its own. Settle it by hand, or plan it anew. |
| `IN_DOUBT` | Look into the other system, then `compensation resolve` with `COMP_CONFIRMED_COMPLETE`, `COMP_CONFIRMED_PARTIAL` (and `--reversed-minor`), `COMP_CONFIRMED_FAILED` or `COMP_ACCEPTED_UNKNOWN`. |

The report adds the amounts up per currency. The target of a compensation without an established amount is listed apart.

## Security properties

| Property | How | Tested in `crates/gateway` by |
|---|---|---|
| Nothing that the policy held or blocked is sent or journaled | The journal needs a `Permit` | `what_the_policy_holds_or_blocks_never_reaches_the_journal`, `calls_over_http_are_journaled_alike` |
| Fail closed | No intent on disk, no call; no evidence on disk, no answer | `invariant_06_no_call_is_sent_or_answered_that_the_journal_does_not_have` |
| A crash loses no call | Intent before sending, and classification at every lease | `a_crash_leaves_the_call_in_doubt_until_an_operator_resolves_it`, which kills the gateway |
| No automatic retry | No code sends a recorded call again | The same test, and `a_compensation_without_an_answer_is_in_doubt_and_not_repeated`; both count what the server got |
| One writer | Lock, epoch and token | `without_its_lease_a_gateway_neither_sends_nor_hands_on`, `only_one_gateway_holds_the_journal` |
| Tamper evidence | The audit log's chain, head, checkpoints and anchors | `a_journal_can_be_anchored_and_replayed` |
| With `privacy`, no values for who has only the log | Encrypted in both modes | `a_protected_journal_says_nothing_without_the_keys_and_still_settles_calls` |

What it does not do:

- "In doubt" is all it can say. A server that did the work and one that never got the call look the same.
- A hash proves what the server answered, not that the answer is true. The same goes for the operator's evidence, note and attested output.
- Resolutions do not say who made them. Whoever can run the gateway with its keys can record one.
- The journal has no arguments and no results, but the business key contains the argument values it is made of, in clear text unless there is [`privacy`](AUDIT_PRIVACY.md#journaled-calls). Do not derive it from secrets.
- An approval is used up by the decision. If the contract then refuses the call, it needs another one.
- In MCP 2026-07-28 a server can answer a call with a question to the user. The journal has that as an answer, and the repeated call as a new one. A call that ended in a question cannot be compensated. A compensation that is answered with one is in doubt.
- If an anchor cannot be reached, an event can be in the journal although its call was refused or its answer withheld. The journal is right.
- If an HTTP client hangs up before the answer, its call is listed as `unfinished` until its MCP session ends or the gateway starts again. A cancellation over HTTP is matched to its call only within an MCP session; without one, it is passed on and the journal does not have it.
- Whoever can write to the folder of the log can take the fence away. That stops the gateway's journaled calls, and releases none.

## Differences from REWIND

| REWIND | Here | Why |
|---|---|---|
| A SQLite database with its own migrations, checks of the file system and `verify` command | Events in the audit log | One log and one hash chain. `agenttaint-gateway verify` covers it. |
| Contracts in YAML | JSON | The format is the same, and REWIND's loader reads these files as well. |
| `redact` paths | Refused | They blank stored arguments. Nothing of them is stored here. |
| Asks the server for its tools and refuses a call to one it does not list | Not for proxied calls; only before a compensation | The gateway rebuilds a call from the policy's permit and sends no requests of its own to the server. |
| Every tool has to be in the contract | Only with `"scope": "server"` | The layer can be switched on per tool. |
| The contract is checked first | The policy decides first | What the policy refuses must not depend on a contract. |
| Forwards a cancellation that it could not record | Drops it, and the call goes on | Nothing passes that the journal does not have. |
| stdio | stdio and HTTP | The gateway has both. |
| A compensation is sent on the operator's word | The policy decides about it as well | No call goes around the policy. |
| Errors name a code and category | Also the `call_id` | The operator starts from it. |
| A call that is not finished is classified when the proxy starts | At every lease, also that of an operator's command | Same rule, one place. |
| Speaks one MCP revision | Any for proxied calls, and 2024-11-05 to 2025-11-25 for a compensation | The messages it uses are the same in these. |

The rest are details of the languages:

- Hashes are of the [canonical JSON](../crates/contracts) that the kernel uses everywhere. It is REWIND's, except for floating-point numbers with an exponent (`1e16`, not `1e+16`).
- Integers beyond 64 bits and results outside a number's range are errors.
- Regular expressions in a schema are those of the Rust validator, not of Python.

[`compat/rewind-python`](../compat/rewind-python) runs 403 cases through both: contracts, business keys, rules, paths, state transitions, resolutions, compensations and reports. The recorded answers are part of the tests, and the reference itself can be asked again.
