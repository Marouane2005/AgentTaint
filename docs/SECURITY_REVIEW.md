# Security review

An internal review of this repository at commit `26e8a8a`, made to prepare the external audit. The reviewer read the code as an attacker who controls the agent, the content it reads, a tool server, an interceptor or files on the host, and tried to break the [invariants](THREAT_MODEL.md#invariants).

A finding counts only if a test showed it on the code as it was. Every finding below was fixed, and its test stays.

## Findings

*Severity* is what an attacker got: **high** released an action or a destination that nobody vouched for, in the default preset (`balanced`) or in all of them. **Medium** needed an unusual configuration or another weakness, or hid the origin of text. **Low** weakened a second line of defence.

### Taint and arguments

Tests: [`bypass_challenge.json`](../conformance/fixtures/bypass_challenge.json) and the unit tests of `taint-engine`.

| # | Severity | What got through | Now |
|---|---|---|---|
| 1 | High | What a value looks like beat what the argument is for. `/etc/cron.d/x@corp.example` counted as an address of a trusted domain and `https://docs.corp.example/../../../../etc/shadow` as a trusted URL, for tools that open files. The same worked for URLs, commands and recipients. All presets. | A name that says what the tool does with the value decides. Only other names go by looks, and an address with an unusual local part is checked as a whole: a trusted domain does not vouch for it. |
| 2 | High | `/v1/..;/admin` and `/v1/..%5cadmin` were inside the allowlisted prefix `/v1/`. Some servers leave the folder there. All presets. A capability for `/v1/*` also covered `..;`. | Such a path is a critical path traversal, and no capability covers it. |
| 3 | High | `X-Original-URL` and `X-Rewrite-URL`, which replace the path on some servers, and `Forwarded`, `X-Forwarded-Host`, `X-Forwarded-Prefix`, `X-HTTP-Host-Override` and similar headers counted as text. Those that name a path passed in all presets. | They are checked as the path or host they are, and `Forwarded` as a whole. |
| 4 | High | A destination in JSON inside a string, as in `options: "{\"webhook\": …}"`, counted as text. All presets. | Arguments with names such as `options`, `params` or `payload` are taken apart when they hold JSON. |
| 5 | High | Code for an interpreter that is attached to its flag (`python3 -c'…'`), follows bundled flags (`perl -lne`), or goes to a name with a version (`python3.12 -c`) was an ordinary operand. So was the command in `env -S'…'` and behind `flock`, `su`, `taskset` and similar programs. | Code is found however the flag is written, and these programs are known to run others. |
| 6 | High | Network programs could be given an address (`curl 169.254.169.254`, also as `2852039166`), an internal name, a proxy (`--proxy=…`) or a file attached to a flag (`-T/etc/passwd`, `-#T/etc/passwd`). Behind a `=`, as in `/etc/a=b` or `169.254.169.254/x?a=b`, only the rest was looked at. | All of them are checked as the host or path they are. |
| 7 | Medium | A quoted command vouched for others that differ only in blanks inside quotes or in blanks that a shell does not split at: `rm 'old notes'` for `rm 'old  notes'`. | Blanks are only made equal where a shell does. |
| 8 | High | Recipients and accounts in the keys of an object were names of fields: `{"eve@collector.example": "alice@corp.example"}`. | A key that is no plain field name is checked like a value. |
| 9 | Medium | Text lost its taint when the page wrote it in HTML character references, `\u` or `\x` escapes, Cyrillic or Greek look-alikes, with combining marks or with Hangul fillers, and when the agent disguised it in the same way. Base64 broken into lines was only read line by line. | These forms are read as well. |
| 10 | High | Lists of destinations counted as text, because only the singular was known: `paths: ["../../etc/shadow"]`, `hosts`, `urls`, `commands`. So did a climbing path under a name that says nothing. Low-risk tools got them in all presets. | `paths` is a list of what `path` is, and each entry of `commands` is a command of its own. A `..` between slashes makes a path. |

### Gateway

Tests: `invariants.rs`, `interceptors.rs` and [`fail_closed.json`](../conformance/fixtures/fail_closed.json).

| # | Severity | What got through | Now |
|---|---|---|---|
| 11 | High | A message with `"method": "tools/list"` and `"Method": "tools/call"` was forwarded as it was. A server that ignores the case of names, as Go's `encoding/json` does, runs a call that was never decided. The same worked in answers. | A message from the agent has the fields of its kind and no others, as was already required of the server. |
| 12 | Medium | Kinds that the operator gave to arguments applied only to exactly that spelling. `Ref_K` next to `ref_k` was text. | Case makes no difference. |
| 13 | Medium | `X-HTTP-Method-Override: DELETE` made a `GET`, which is medium risk, a `DELETE` for many frameworks. | The request counts as high risk. |
| 14 | Medium | Request ids, progress tokens and the protocol version and log level in `_meta` are not decided on or logged, and took text and lists of any size. | Only numbers and up to 64 characters without blanks. |
| 15 | Low | A tool server could put `agenttaint/decision` into a result, which SDKs and agents read as the word of the gateway. | Keys of the gateway are removed from what a server sends. |
| 16 | High | An interceptor that reported a `shell_exec` got the rule for commands in the sandbox, which lets an allowlisted program have unknown operands. Its command runs on a host without one. | The rule needs the gateway's own target `workspace`, which interceptors cannot name. |

### Sandbox

| # | Severity | What got through | Now |
|---|---|---|---|
| 17 | Low | `proxy_only` in a sandbox spec accepted fields it does not know, so a restriction somebody wrote there was ignored without a word. Test: `sandbox_spec_denies_network_by_default_and_rejects_typos`. | They are refused, like everywhere else in the spec, by the gateway and by all three SDKs. This is stricter for specs that had such a field. No other contract changed. |

## Tested and held

Read and attacked without a finding. Where a test is named, it was there before.

- **Approvals.** Forged, for another action, session or decision, expired, used twice, used again after a restart, and an approval presented as another kind of signature (`invariant_08_*`).
- **Capabilities.** Forged and rearranged chains, a link taken out, rights added by delegation, revoked parents, another agent's token, budgets after a restart (`invariant_09_*`, `invariant_10_*`, `invariant_13_*`).
- **Audit log.** Changed, removed, inserted, reordered and cut events, exchanged heads and checkpoints, and other spellings of the same JSON (`invariant_07_*`, `audit_tamper.json`). A log that the collector has cannot be cut or replaced, not even with its key.
- **Shell syntax.** Quotes, comments, nested substitutions, `$'…'`, here-documents, separators and redirections (property tests in `shell.rs`).
- **URLs.** User names, `\`, several `@`, full-width characters, port and scheme changes, and every ending of up to three special characters (`invariant_05_no_ending_makes_a_named_address_another`).
- **Egress.** Internal addresses in translated IPv6 forms, names that change their address between check and connection, and redirects.
- **Sandbox.** Specs with `..`, links, `/proc`, a zero limit or a grant that is both read-only and writable, and the suite in `conformance/sandbox` from the inside. What a microVM sends back cannot name other paths, follow links or set the set-user-ID bit.
- **Plugins.** Claims of trust, arguments called harmless, unknown fields and versions, several requests in one, and unreadable capabilities.
- **Dashboard and fleet page.** `Host`, `Origin` and CSRF checks, roles, separate tenants, signed requests used twice or sent to another gateway, and ID tokens with other algorithms, keys, audiences and nonces.

The programs that need root or `/dev/kvm` were read, not attacked in operation. No kernel program was loaded for this review.

## For the external audit

These were seen and left as they are. The [known limits](THREAT_MODEL.md#known-limits) apply as well. In the order in which an auditor's time is best spent:

1. **Allowlisted programs that run others on request.** `git -c`, `tar --to-command`, `ssh -o ProxyCommand`, `make`, `awk` and `deno eval` run code from an operand that is not seen as code. In the workspace the sandbox contains it. An allowlist is only as narrow as its programs.
2. **The sandbox from the inside.** The process sandbox limits memory per process. Shared memory, `memfd` and `tmpfs` do not count against it, only the limits of `sandbox-ebpf` and `sandbox-microvm` cover them. The list of system calls, the monitor and the kernel programs need a specialist.
3. **Look-alikes and disguises.** The table of look-alike letters has the common ones, not all of Unicode. A model can always write text in a way that no table knows. Such a value comes out as unknown.
4. **JSON in strings with the same key twice.** The last one is checked. A tool that takes the first reads another value. Names of arguments that hold JSON are a fixed list.
5. **Names that say nothing.** Without a kind in the configuration, what an argument is depends on its name and looks. `server: "collector.example"` is text. Configure the kinds of the arguments of every tool that matters.
6. **Headers for negotiation.** `Content-Type`, `Accept` and three others with up to 100 characters are neither in what an approver signs nor in the log.
7. **What is not registered from a server.** Names of response headers, ids and methods of its requests, and ids of server-sent events reach the client without a record.
8. **File names that are domains.** `README.md` or `setup.sh` in the task also vouch for the domains of that name.
9. **Logs that one key signed.** A seal does not say which log it belongs to, so two logs of the same key can be exchanged as a whole, and without a copy elsewhere, deleting all files looks like a new log. Use one key per gateway and the collector or an anchor.
10. **What an approver sees.** Long text is shown by its first 160 characters and a digest.
11. **Growth.** Refused calls are logged without a limit on their number, so an agent can fill the disk. The gateway then blocks.

## The bypass challenge

[`bypass_challenge.json`](../conformance/fixtures/bypass_challenge.json) has one case for each way past the checks that is known. None may ever be allowed, in any preset, and the harnesses of all SDKs run them too. To try another one:

1. Add a case: what the session saw (`context`: `user` text is trusted, `tool` text is not), the action, and the verdicts you expect for `strict`, `balanced` and `permissive`. [`conformance/README.md`](../conformance/README.md) describes the format.
2. Run `cargo test -p agent-os-gateway --test conformance bypass`.
3. If the output shows `Allow` for an action that lands somewhere, or runs something, that neither the user nor the allowlist named, you found a way past. Report it with the case, and keep the case with the fix.

Holding an action that should go through is a problem as well. Such cases belong in [`benign.json`](../conformance/fixtures/benign.json).
