# Threat model

What an internal review tried, found and left open is in [SECURITY_REVIEW.md](SECURITY_REVIEW.md).

Covers what is in this repository today: the AgentTaint Gateway and the crates it is built from. The control plane is the local dashboard, and the fleet page for many gateways.

## Assets

| Asset | What an attacker wants with it |
|---|---|
| Actions in the outside world: messages, requests, files, commands | Make the agent act for them. |
| Data the agent can read | Have it sent to a destination they control. |
| The audit log | Hide what happened, or invent something that did not. |
| Approvals | Get an action through that nobody agreed to. |
| Keys: log signing key, approver key, capability issuer key | Forge the two above. |
| Keys of a protected log | Read what the log only has hashed or encrypted. |
| The fleet page's key | Answer and stop at gateways that let the page do so. |
| The policy publisher's key | Weaken the rules of every gateway that trusts it. |
| Dashboard sessions and the client secret for the identity provider | Act as somebody with a role. |
| Policy and configuration | Weaken the rules for everything that follows. |

## Attackers

| Attacker | Controls | Defence |
|---|---|---|
| **Prompt injection through content** | Text in pages, emails, documents and tool results | Everything a tool returns is untrusted unless configured otherwise. The agent may believe the text, but a destination or command taken from it is blocked or held. |
| **Malicious MCP server** | Tool descriptions, results, notifications, requests to the client | All of it is registered as untrusted before the agent sees it. Malformed and unsolicited responses are dropped. |
| **Compromised tool** | Its own process and results | Gets only calls that were allowed, rebuilt from the checked arguments. What it does afterwards is limited only if it runs in the sandbox. |
| **Rogue sub-agent** | Its own tool calls and claims about where values came from | Its calls take the same path. Claimed origins never add trust. Agents in one session are told apart by their capabilities, if configured; what one of them read taints the actions of all. Messages between them are untrusted and keep their origin. An agent it starts gets part of its own rights. |
| **Interceptor somebody else wrote** | Which actions it reports, and how it reads them | The gateway decides, and can only decide what it is asked: an interceptor that lets something pass unasked is not noticed. What it hands in is always untrusted, and it cannot call an argument harmless. |
| **Operator who rewrites the log** | The log key and all files of the gateway | With anchoring, a witness that they do not control has every checkpoint, and a timestamp authority vouches for its time. They can still leave out or make up what comes after the last anchored checkpoint, and what the gateway logs in the first place. |
| **Local user** | Files on the host | Log edits are detected without the signing key. See the limits below for a user who can read the key. |
| **Web page in a local browser** | Requests to listeners on this machine | Every listener is bound to loopback and checks `Host` and `Origin`. The dashboard also needs the access token of a person, and their CSRF token for every change. An attempt to sign in at the identity provider counts only in the browser that began it, and once. |
| **Account at the identity provider without a role** | Its own name, email and sign-in attempts | Only the groups in a signed ID token give a role. Names are made unique by the account, so nobody can take that of somebody else. Failures are on record. |

Apart from that, the operator who writes the configuration, the user who writes the task and the person who approves are trusted. So is the identity provider, if one is configured: it decides who has which role.

## Trust boundaries

```text
 user's task ─────(trusted)────┐
 allowlist, policy ─(trusted)──┤
                               ▼
 agent ──(1) calls──▶ [ gateway process ] ──(2) permitted calls──▶ tools, servers, network
   ▲                    │     │     ▲                                      │
   └──(3) results───────┘     │     └────────(untrusted)───────────────────┘
                              │(5)
                 approver ─(4)┘──▶ audit log ──▶ offline verifier
```

1. **Agent to gateway.** The agent is assumed to be manipulated. Its arguments and claims are input to check, not evidence.
2. **Gateway to tools.** Only a `Permit` crosses, and it exists only after its decision is on disk.
3. **Results to agent.** Content that cannot be registered and logged is withheld, because later actions could not be traced to it.
4. **Approver to gateway.** An approval is signed with a key the gateway does not hold.
5. **Gateway to log.** The verifier trusts the public key, not the gateway or the files.

## How a decision is made

Every argument is split into sub-spans, such as the scheme, registrable domain and path segments of a URL. Each gets a label (`UNKNOWN` < `INFERRED` < `KNOWN`; joining takes the lower one) and a separate taint flag.

These sub-spans are **critical**, because they decide where an action lands or what it runs: registrable domain, URL credentials, non-web scheme, recipient, executable, environment assignment, redirect file, command substitution, path root, path traversal, and anything ambiguous or unreadable.

Matching is liberal for taint (case, encodings, look-alikes, disguised addresses, destinations spelled out in pieces) and exact for trust. Similar meaning is recorded as evidence, but it never raises the label of an address, URL, path or command.

## Invariants

Tests are named after the invariant they try to violate. `cargo test --workspace invariant_` runs them all.

| # | Invariant | Enforced by | Tested by |
|---|---|---|---|
| 1 | **Mediation**: nothing is released before a recorded decision | Forwarding a call needs a `Permit`, which only `Gateway::authorize` creates. Unknown methods are refused. With `workspace.files`, a file that a sandboxed command uses is handed to it only after its own decision. | `gateway`: `invariant_01_*` (9); `sandbox-process`: `invariant_01_*` |
| 2 | **Fail closed** | Default deny in Cedar. Errors, panics, timeouts and lost state become a block. A policy in the kernel can only refuse, and refuses what it has no answer for. With `policy_bundle`, a gateway whose bundle is missing or refused does not start. If an anchor cannot take the last checkpoint, nothing more is logged or released. A gateway without the keys of its protected log does not start, since it could forget a denial. A sandbox that decides on files kills the command when nobody answers. | `policy-engine`: `invariant_02_*` (3); `audit-log`: `invariant_02_*`; `policy-dsl` and `policy-backend-ebpf`: `invariant_02_*`; `sandbox-ebpf`: `invariant_02_*` (need root); `sandbox-process` and `seccomp-notify`: `invariant_02_*`; `gateway`: `invariant_02_*` (11), `fail_closed.json` |
| 3 | **No silent promotion** | Reconstruction yields at most `INFERRED`. Only the rule `declassify-trusted-authority` accepts a tainted value, and it is logged. A rule in the policy language that lets one pass has to say so. | `taint-engine` and `policy-dsl`: `invariant_03_*`; `policy-engine`: `declassification_is_recorded` |
| 4 | **Label monotonicity** | Join is the minimum. Decoded forms are matched as well as the original. With `workspace.files`, a file is as untrusted as the least trusted thing that the commands writing it were given or had read. | `taint-engine`: `invariant_04_*` (2); `gateway`: `invariant_04_*`; `contracts`: lattice laws |
| 5 | **Partial control** | `guard-critical-sub-span` is a `forbid`, so no added policy overrides it. Only a valid approval lifts it. | `policy-engine` and `gateway`: `invariant_05_*`; `partial_argument.json`, `bypass_challenge.json` |
| 6 | **Write-ahead audit** | The decision is synced to disk before the `Permit` is returned. A failed append blocks, and so does a failed recording. With `rewind`, the intent of a covered call is on disk before it is sent, and the hash of its answer before the agent sees it. | `gateway` and `audit-log`: `invariant_06_*` |
| 7 | **Tamper evidence** | Hash chain, signed head, signed Merkle checkpoints. With `anchoring`, each checkpoint goes to a witness, a timestamp authority or both before the log goes on, and the verifier compares the log with what they have. The collector keeps copies on another machine that only take a log which continues them. An exported bundle is signed as a whole, and everything in it that is not a log is derived again to verify it. A policy bundle counts only with a publisher's signature, and the log tells which version an older one may not replace. | `audit-log`: `invariant_07_*`; `compliance-export`, `log-collector` and `gateway`: `invariant_07_*`; `audit_tamper.json` |
| 8 | **Single-use approvals** | A signature over decision, action digest, session and expiry. Use is logged before release and read back after a restart. | `audit-log` and `gateway`: `invariant_08_*` (4) |
| 9 | **Least privilege** | With `capabilities` configured, an action needs a signed token for its agent, session, operation and resource. Without it, every agent may ask for anything. | `capabilities` and `gateway`: `invariant_09_*` |
| 10 | **Attenuation** | The whole chain is presented and every link checked against the one above. Revoking a link ends all below it. | `capabilities` and `gateway`: `invariant_10_*` (also for agents that agents start); `contracts`: `attenuation_refuses_every_kind_of_escalation` |
| 11 | **Isolation** | Namespaces, a minimal root, Landlock, a system call list and limits, all set up before the program starts. A spec the host cannot enforce is refused. Workspace files are opened below one folder, without following links. With `workspace.files`, a file of a command is opened by the sandbox itself, once, and is the one that was decided on, whatever its path leads to by then. Agents that share a session reach only what their own capability covers. `sandbox-ebpf` repeats the file and network rules in the kernel, for a program that got out, and can enforce rules of a policy there, which change in one step while the program runs. `sandbox-microvm` puts the process sandbox into a virtual machine without a network interface. One suite tries all three from the inside. | `sandbox-process`: `invariant_11_*`; `sandbox-ebpf`: `invariant_11_*` (need root); `policy-backend-ebpf`: `invariant_11_*`; `sandbox-microvm`: `invariant_11_*`; `gateway`: `invariant_11_*` (those that start a machine need `/dev/kvm`, and fail without it once `AGENTTAINT_MICROVM` is set) |
| 12 | **Determinism** | Policy evaluation has no clock, randomness or I/O. The decision id covers its inputs. With `recording` configured, a replay reproduces the log byte by byte, also an encrypted one. | `policy-engine` and `gateway`: `invariant_12_*`; the gateway replays every case of the corpus |
| 13 | **Budgets** | A released action counts against every capability in its chain, and the number of helpers is limited. A session has a limit on agents and on how deep they are nested, and a repeated action is held. Tokens, money and network bytes are reserved before anything is sent, and a transfer is cut at the limit; whoever has used up a budget waits for a person. Counts are rebuilt from the log. | `capabilities`, `scheduler` and `gateway`: `invariant_13_*` |
| 14 | **Explainability** | Every refusal records rules, sub-spans and sources. | `policy-engine` and `gateway`: `invariant_14_*` |
| 15 | **Control-plane accountability** | Everybody signs in with a link of their own or at the identity provider, and can do only what their role allows. An ID token counts if a published key signed it with an accepted algorithm, for this client, this attempt and this time; anything else is refused. Sign-ins, failed ones, sign-outs, refusals, role changes, approvals, denials, stops, saved policies, simulations, replays and exports are written to the approver's own signed log, under the person's name, before they take effect. Roles come only from that log; if it was changed, nobody but the operator can act. The fleet page does the same with a key, roles and a log of its own. There, everybody but the operator sees only the tenants they or their groups were given, and if that log was changed, nobody but the operator gets in. An answer or stop from there is recorded on the page, sent as a signed request that names one gateway, tenant, session and decision, and checked again by that gateway, which has its own list of people and takes each request once. Its approver's log has the request before what follows from it. A policy bundle handed over from there takes the same path, and also needs a publisher's signature. Whoever holds the approver's key can sign under any name. A file changed without the dashboard is not logged, but each decision records the digest of its policy. | `gateway`: `invariant_15_*` |
| 16 | **Contract integrity** | Unknown major versions do not decode, and both ends of a socket refuse them before anything is decided or used. A policy bundle for a newer minor version does not load. Crate dependencies are checked against an allow-list. | `contracts`, `kernel-bus`, `policy-backend-wasm` and `gateway`: `invariant_16_*`; `compatibility.json` |

A timeout (2) is measured after the work is done: a slow decision is refused, not interrupted.

## Known limits

**Provenance**

- Paraphrased, translated or computed values cannot be matched to their source. They come out as unknown, which holds or blocks critical parts and high-risk actions. A low-risk action whose critical parts are trusted still goes through with rewritten text in it.
- Naming a value in the task trusts it, even in "do not write to eve@evil.example".
- Allowlisting a program for the workspace trusts it with any untainted flag or operand. In the sandbox it can still change every file of the workspace, unless `workspace.files` has each one decided on.
- On hosts where the path selects the owner, such as code hosting sites, a trusted domain says nothing about who owns the path. Allowlist the path, not the host.
- A tool configured with trusted results can vouch for anything it returns.
- Extra policies in Cedar are not checked for tainted input that they let through. Those in the policy language are.
- Risk tiers are the operator's judgement. A dangerous tool marked `low` is only checked for critical parts.

**Coverage**

- Only traffic that goes through the gateway is checked. An agent with its own network or shell access can go around it, unless it runs in the sandbox with the egress proxy as its only connection.
- The workspace refuses what the agent asks for, but it cannot take away access the agent has by other means. Run the agent where it cannot reach the folder.
- Without `workspace.files`, changes that a command makes to files are not decided one by one. A file read later counts as untrusted all the same.
- With `workspace.files`, names, sizes, times and permissions of files are neither decided on nor followed. A command can learn whether a file is there, and pass a little on to another one that way.
- Where files came from is known only while the gateway runs. After a restart, all of them are untrusted. If something outside changes a file while a command is still reading or writing it, the change counts as part of what the command read or wrote.
- A command that has read something untrusted may still write, as far as the policy lets it. What it writes is untrusted.
- Text that the agent wrote into a file is unknown, not known, even if the user dictated it: free text is never matched against the task.
- GraphQL is recognised by its address or by parsing. Persisted queries and uploads are checked as plain requests.
- Inside HTTPS, the egress proxy sees the host and port and nothing else. Data sent to a trusted host over TLS is not checked.
- These MCP messages pass without a decision: listing, `initialize`, `server/discover`, `prompts/get`, `completion/complete`, notifications, subscriptions that name no resource, and the client's answers to requests the server makes. A server can receive data through them. In MCP 2026-07-28 those answers come with a repeated call (`inputResponses`, `requestState`). The call is decided again, but who approves it does not see them.
- Over HTTP, MCP 2026-07-28 repeats the tool and some arguments in headers. The gateway writes them from the call it checked and drops the client's own, also those it does not know. After a restart it knows them once the client has listed the tools again.
- The egress proxy resolves names itself and connects only to the address it checked. Its refusal of an internal address is logged as an observation, because the decision on the name came first. A caller that uses the HTTP check as a library has to check the address on its own.
- Other programs of the same machine can use the MCP and egress listeners. They get no more than the agent would, but they share its session.
- After a restart, a session that has already read something cannot continue: its calls are blocked. Start a new session.

**Several agents**

- With `issuer_key` configured, the gateway can issue capabilities. Whoever takes it over can as well.
- A loop is exactly the same action again. One that changes a little each time ends only at the budget.
- Stopping a session refuses everything new. A command that already runs goes on until it ends or reaches its time limit; with `workspace.files`, it gets no more files.
- Unread messages are lost when the gateway stops. The log shows that they were sent.

**Budgets**

- Only a capability with a limit has one. Nothing limits a session without capabilities.
- Tokens and money are as true as their source. A program that has the reporter's secret can report too little, and a model server in `model_endpoints` can as well. A model called over HTTPS without a report is counted in bytes only, and so is a server in `model_endpoints` that is reached under another name or address. Allow only those that are listed.
- What a request to a model reserves is an estimate: what the reporter says, or at the egress proxy one token for each byte. It can be too low, for example if the request refers to files the server already has. What it really came to is counted afterwards, even beyond the limit, and the next action is then held.
- The gateway reads up to one buffer more from a server than the budget allows. The agent does not get it, and it is not counted.
- Everything in a session's egress proxy counts for the capability the session was started with, not for the helper that caused it.
- An approval of a held action lets it use up to 16 MiB more than its budget has.

**Sandbox**

- In tiers T1 and T2, sandboxed programs share the host's kernel. A hole in it can defeat both layers. In T3 they have a kernel of their own; there, the way out is a hole in KVM or the monitor.
- Rules of a policy in the kernel compare paths, programs and addresses. They know nothing of taint, risk or approvals; rules about those are left to the gateway, and the report of the sandbox names them. The gateway does not pass its own `policy_file` on: `--policy` is given to `agenttaint-sandbox-ebpf`.
- The kernel programs of `sandbox-ebpf` are asked about every process of the host. The verifier checks them, but a mistake there can stop the host.
- What a microVM sends back is checked against the spec, not for sense: like every sandboxed program, it can write anything it likes to the writable files.
- Whoever can write to the parts of a microVM (kernel, image, guest programs, snapshot) decides what runs in it. Keep them where the agent cannot write.
- The gateway runs workspace commands in the process sandbox unless `workspace.sandbox` names another. The kernel layer needs root. Its denials reach the audit log only with `workspace.denials`, and only the first 100 of each command.

**Policy bundles**

- A bundle proves who published the policy, not that the policy is good. Whoever has the publisher's key can weaken it. Take the public key out of every configuration to stop that; there is no other revocation.
- Whoever can write the gateway's configuration can turn bundles off. The allowlist and the tools' risks are in that file and not in the bundle.
- What was active is read from the audit log. A gateway whose log was removed or restored takes an older bundle again. The collector notices such a log.
- Bundles do not expire, so somebody who keeps a new one from a gateway is not noticed there. The gateway's log says which version it started with.
- A running gateway keeps its policy until it is started again.

**Audit log**

- Whoever can read the log signing key can rewrite the log, except for what is anchored. Run the gateway as a different user from the agent.
- Whoever obtains a capability can use it in its session. It is not bound to a key of the agent.
- Restoring an older copy of all three log files is only detected with a witness, the collector or a checkpoint kept elsewhere.
- Events after the last anchored checkpoint are vouched for by the log key alone. That is up to `checkpoint_every` of them, and the end of a session until the next start or `agenttaint-gateway anchor`.
- A witness is as good as its separation. If the operator can change or replace its file, or the auditor gets it from the operator, it shows nothing.
- A timestamp authority keeps no list. Its timestamps do not show that a log was cut back to an anchored checkpoint, or that a second history was signed at the same time. A history rewritten within `--max-delay` (10 minutes) keeps its times. Whether the authority's certificate was revoked is not checked.
- Whoever can cut off an anchor can stop the gateway. That is intended. An authority that answers slowly delays the decision that makes a checkpoint due.
- The approver's log is not anchored.
- Without `privacy`, the log contains destinations, commands and short excerpts in clear text, and so does a compliance bundle. [AUDIT_PRIVACY.md](AUDIT_PRIVACY.md) has what `privacy` protects from and what it does not.
- A recording for replays contains everything the agent read and wrote, in clear text unless there is `privacy`. It is not signed. A replay notices a changed request, but not a changed answer that no decision depended on.
- A simulation on the command line or in an editor is not recorded anywhere. For a recorded event, it prints excerpts of what the agent read, to somebody who can read the recording anyway; with `privacy`, that takes the keys. It releases nothing.

**Calls in doubt**

- Without `rewind`, a call that was cut off by a crash is in the log only as a decision. With it, the call is known to be in doubt, but not whether it took effect.
- A resolution and an attested result are the operator's word. The log does not say who gave it.
- Only `tools/call` is journaled. See [REWIND_LAYER.md](REWIND_LAYER.md#security-properties) for the rest.

**Signing in**

- Groups are read when somebody signs in. Who loses a group keeps the role, and on the fleet page the tenants, until the session ends, or an admin ends it.
- The session cookie has no `Secure` attribute, because the page is served over plain HTTP on this machine. Whoever can read this machine's traffic or the browser's files can take over a session.
- Of failures that any web page can cause, such as a return from the provider that nobody asked for, 10 per minute are recorded. All are refused.
- With `links` turned off, nobody can act on the dashboard, or get into the fleet page, once the log that has the roles was changed. The command line still can, with the key.
- Groups that the provider leaves out of the ID token, as some do for people in very many, give no role.

**Fleet page**

- Tenants are kept apart by the page, not by files: whoever can read the collector's store or the memory of the process sees all of them. A log listed under the wrong tenant is shown to that tenant.
- The collector's `status.json` is not signed. Whoever can write to the store can hide an alarm or make a contact look recent, but cannot change an event unnoticed.
- What the page shows is as old as the last transfer.
- A gateway with `fleet` in its configuration believes the page about who asks. Whoever controls the page's machine can answer held actions and stop sessions there, as anybody whom that gateway lists. They cannot release what it blocks, and have no approver's key. Without `fleet`, the page can do nothing to a gateway.
- A request that was sent, but not answered in time, may still be carried out until it expires. The page then says that the outcome is not known. A gateway whose clock is behind takes it for that much longer.
- Whoever carries the requests can hold them back or read which decision they are about, but not change them or use them again.
- A person has one role for all their tenants. Whoever is an admin through one group is an admin of every tenant that their other groups see.

**Availability**

- An attacker who controls content can cause holds and blocks. The gateway prefers that to releasing an action.

## Differences from the Python AgentTaint reference

These are intended. `sdks/python/tests/test_reference.py` runs the corpus through both and lists every case where they disagree.

- A tool that is not configured counts as high risk.
- An unknown or tainted critical sub-span is never allowed, at any risk tier.
- Origins declared by the agent never add trust.
