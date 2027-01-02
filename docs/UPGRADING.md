# Upgrading

Everything that crosses a process boundary, and most of what is stored, has a contract version, `major.minor`. This version is 1.11.

- **A new minor version** adds something. Everything of the same major version keeps working together.
- **A new major version** changes or removes something. A program refuses another major version instead of guessing, so nothing half-works and nothing is let through.

There has been no contract version before 1. What came before it is the Python package `agenttaint` 1.0, and [there is a tool](#from-the-python-package-agenttaint-10) that moves its files.

## Who checks what

| Between | Said by | If the major version is another one |
| --- | --- | --- |
| Interceptor and gateway | `contract_version` in every request and every answer | The gateway answers `{"error": …}` and decides nothing. The SDK raises `GatewayError`. |
| Workspace or agent client and gateway | `contract_version` in every answer; optional in a request, where nothing means 1 | The same. `agenttaint-sh` exits with 126. |
| Gateway and sandbox backend | `contract_version` in the spec | The backend exits with 125 and runs nothing. |
| Sandbox that asks about files and gateway | The first line of each | Nothing runs. The backend exits with 125. One from before 1.11 does not know `--files` and runs nothing either. |
| Fleet page and gateway | Every signed request and answer | The request is refused; the page takes the outcome for unknown. |
| Capability | Its claims | Refused. Issue it again. |
| Audit log | Every event, checkpoint and head, and every receipt of an anchor | It does not verify and does not open. The error names the version. |
| Compliance bundle | `format` and `contract_version` in the manifest | `agenttaint-verify-bundle` refuses it. |
| Signed policy bundle | `contract_version` in what is signed | The bundle is refused, also if only its minor version is newer than the gateway's: its rules could rest on facts the gateway does not know. |
| Policy compiled to WebAssembly | The section `agenttaint.question` | `host.mjs` refuses to load it. Compile it again. |
| Configuration | `version`, which is 1 | Refused before anything else in it is read. |

The error says both versions, as in `unsupported contract major version 2 (this program speaks 1.11)`. Gateways before 1.8 do not say their version in answers of the sockets. An SDK takes that for version 1.

## To a new minor version

Gateway, plugins and SDKs can be replaced in any order. Only a signed policy bundle waits for the gateways: publish one made for the new version once all of them are upgraded, or name the older version with `policy-bundle create --contract-version`. Older bundles keep working.

1. Let the sessions end and stop the gateway. After a restart, a session that has read something cannot go on.
2. If the configuration has a `recording`, name a new file there and keep the old one. The audit log simply continues.
3. Install the new programs and start.

A replay makes every decision again, with the rules that are built into the gateway, and those can change with a minor version. A recording can therefore only be replayed by a gateway of the version that made it; another one says which version that is. With a new file, replays and the simulations on the dashboard work for everything since the upgrade. For older sessions, keep the old `agenttaint-gateway`.

To go back, do the same with the old programs. They refuse settings they do not know, a policy bundle made for the newer version, and a log with a kind of event they do not know, such as the `policy_activated` that came with 1.7, the `call_journaled` that came with 1.9 and the `budget_charged` that came with 1.10. They also refuse capabilities with a limit on tokens, money or network bytes. In these cases, give them a new log as well. The same goes for a [protected log](AUDIT_PRIVACY.md): gateways from before it take the hashes for the values, and would not remember what was denied.

## To a new major version

1. Let the sessions end, and stop the gateway and the dashboard. A session does not continue across versions.
2. With the **old** programs, export a bundle (`agenttaint-gateway export`) and check it with `agenttaint-verify-bundle`. Keep the old `agenttaint-gateway`, `agenttaint-verify`, `agenttaint-verify-bundle` and the public keys with it: they are what reads it later.
3. Install the new programs, and the plugins and SDKs built for them. All of them have to have the same major version.
4. Keep the keys and the policies. Point `audit_log`, `approvals_dir`, `recording` and `revocations_dir` to new, empty places. Roles are kept in the approver's log, so give them again.
5. Issue capabilities again, and compile policies again that run outside the gateway.
6. Check the policy (`agenttaint-policy check`), then start. To go back, start the old programs with the old places.

Audit logs and recordings are never converted. A log is evidence because nobody can change it and have it still verify. A converted one would only show what the converter wrote.

## From the Python package `agenttaint` 1.0

```sh
# where agenttaint 1.0 is installed, with agenttaint-gateway in the PATH
pip install ./sdks/python
agenttaint-sdk migrate old/agenttaint.yaml new
```

This creates the folder `new` as `agenttaint-gateway init` does and fills in the old settings. The old package reads its own files, so defaults, `${…}` and `.env` mean what they meant there. A file that it finds a mistake in is refused, and so is a key it does not know. The old files stay as they are, so going back means starting the old program. The new configuration is tried out before the command ends.

| Old | New |
| --- | --- |
| `agent_id` | `agent_id` |
| Switches of the policy | `policy.preset`, see below |
| `denylist_tools`, `blocked_recipients` | `policy.denylist_tools`, `policy.blocked_destinations`, which holds for every tool and not only for `email.send` |
| `trusted_values.allowlist` | `allowlist`. A path that ends in `/` is left out: it was one exact value and would now be a whole folder. |
| Trust registry and `risk_overrides` | `tools` and `default_risk`. Results are trusted only if they were `TRUSTED_TOOL` and `from_trusted_tools` was on. |
| Audit database | `decisions-before.jsonl`, one decision per line, readable by you alone |
| `backend.command` | Printed as the `proxy` command to start |
| `dashboard`, `observability`, `internal_path_prefixes`, held calls, approvals, grants | Not taken over |

The old switches do not map one to one. The new preset is always at least as strict:

- `strict`, if any switch blocked what is uncertain, or `allow_trusted_authority` was off. That includes the policy which `agenttaint init` wrote without `--preset`. It held calls of unknown origin, and `strict` blocks them. If you want them held, choose `balanced`, which in turn allows calls to recipients that the task names.
- `permissive`, if `confirm_untrusted_influence` was on.
- `balanced` otherwise.

Old decisions do not get into the new audit log. They were not signed when they were made, and the gateway does not sign what it did not decide. The command prints the SHA-256 of the file, so that you can note it somewhere else.

## Changing the contracts

For whoever works on AgentTaint:

- `conformance/fixtures/contracts.json` has a sample of every contract, and `conformance/fixtures/compatibility.json` every kind of request and answer on the sockets. If one of them has to be *changed*, that is a new major version. For a minor version, only `contract_version` goes up, and new fields and samples are added.
- `conformance/stored/1.5` is what a real gateway of that version left behind. It is never edited. A new version has to keep reading it until the major version changes.
- From version 2 on, a request without `contract_version` is one of version 1, on every socket, and is refused.
