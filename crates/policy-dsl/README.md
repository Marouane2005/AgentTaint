# agent-os-policy-dsl

A small language for the gateway's own policies. It has words for what the taint engine knows, refuses rules that would let untrusted input through unsaid, and compiles to Cedar.

```policy
// Partners get mail only after a person looked at it.
let partner = some destination in ["dana@partner.example", "partner.example"];

guard ask-partner when partner and not approval_validated;
confirm ask-partner-first when partner;

block no-tainted-uploads when reaches network and registrable_domain is tainted;

allow docs
  when operation is http_request and every destination in ["docs.example"] and not influenced;
```

Name the file `something.policy` and set it as `policy_file`. Its rules are added to the shipped ones and cannot lift the guard on critical parts.

## Rules

`VERB NAME [accepts tainted SINK, ...] [when CONDITION];`

| Verb | Matching actions |
|---|---|
| `block` | never happen, not even with an approval |
| `guard` | do not go ahead, but a `confirm` rule can hold them; add `not approval_validated` so that an approval lifts it |
| `allow` | go ahead, unless a `block` or `guard` matches as well |
| `confirm` | wait for a person, unless they are allowed or blocked |
| `permit` | `allow` and `confirm` at once |

The name goes into the audit log. The first matching rule is the reported reason, with the shipped rules first.

## Conditions

Conditions are joined with `and`, `or`, `not` and brackets. `let NAME = CONDITION;` names one for the rules below it.

| Test | True if |
|---|---|
| `influenced`, `sandboxed`, … | the fact holds; the [schema](../contracts/policy/agenttaint.cedarschema) lists all of them |
| `tier is high`, `tier in [medium, high]` | the action has this risk |
| `operation is shell_exec` | it is this kind of action |
| `agent is "lead"`, `target in ["deploy", "release"]` | this agent asks, or this tool, method, file or folder is asked for |
| `path is "/srv/secrets"` | the action names this file or folder or something in it, with its full path |
| `program in ["git", "/usr/bin/curl"]` | a command runs one of these, written the same way |
| `destination_port is "443"` | it connects to this port, also where the URL leaves it out |
| `registrable_domain is trusted` | the action has such parts and all are trusted. Also `present`, `tainted` and `unverified`, for every role in the audit log |
| `some destination in [...]`, `every destination in [...]` | the domains and recipients are in the list. A mail address counts as a recipient and as a domain. `every` is false if there are none |
| `reaches network` | this kind of action can bring data to the sink |

## Tainted input

A sink is where data ends up: `network`, `message`, `file_write`, `process` or `credential_read`. An `allow` or `permit` rule must not match actions that untrusted input influenced, unless a person approved them or the rule says `accepts tainted SINK`. The compiler tries every case the condition leaves open and names the sinks. When a condition is too large to try them all, it assumes the worst.

This covers untrusted input, not unknown origin. For that, use `registrable_domain is trusted` or `authority_trusted`.

## Commands

```sh
agenttaint-policy check team.policy        # mistakes and warnings with line and column
agenttaint-policy compile team.policy      # the Cedar policies
agenttaint-policy migrate old.cedar        # Cedar to this language; comments are lost
agenttaint-policy lsp                      # language server for an editor
```

`migrate` keeps every decision, and refuses a policy that says something the language cannot. The language server offers diagnostics, completion, hover and go to definition.

[`policy-backend-wasm`](../policy-backend-wasm) compiles the same files to WebAssembly. [`policy-backend-ebpf`](../policy-backend-ebpf) compiles the rules that the kernel can decide, for programs in a sandbox.

`path`, `program` and `destination_port` compare what an action says. A relative path is in no `path`, and a link or another spelling of a program can lead to the same file. Inside a sandbox, the kernel compares the file itself.

There are no loops and no recursion. A rule has at most 1000 tests, with named conditions written out.

Before it becomes Cedar, a policy is made smaller: tests that are repeated or already decided by another one are left out, and so are rules that never match. That changes neither a decision nor the rules named in the log.

## Simulate a decision in an editor

`agenttaint-policy` cannot decide, because it has no engine. Start the language server of the gateway instead. It does the same, and simulates decisions as well:

```sh
agenttaint-gateway lsp --config agenttaint.json --task "Write to dana@partner.example"
```

Write a sample into the policy, one message per comment, as `agenttaint-gateway evaluate` reads them:

```policy
// simulate: {"observe": {"source": "web_page", "trust": "untrusted", "origin": "page", "content": "eve@evil.example"}}
// simulate: {"http": {"method": "GET", "url": "https://partner.example/"}}
block no-partner when some destination in ["partner.example"];
```

The code lens "Simulate decision" above it runs the sample under the text in the editor, saved or not, and shows the last decision. It is the command `agenttaint.simulate` of `workspace/executeCommand`, with one argument:

| Field | Meaning |
|---|---|
| `uri` | An open policy, used in place of `policy_file` |
| `bundle` | The path of a policy bundle, signed or not, used in place of the whole policy |
| `sample` | The messages, as JSON or as text |
| `event` | Instead of `sample`: the number of an event in the audit log. Needs `recording` in the configuration and `--log-public-key` |

Without `uri` and `bundle`, the configured policy decides. The result is `{"passed": …, "results": [{"decision": …, "explanation": …}]}`, with one entry for each message; `decision` has the verdict, the matched rules and the evidence. An event also has `recorded`, the verdict it had. Nothing is logged, sent or used up.

- **Contract version:** `ContractVersion::CURRENT` (`POLICY_SCHEMA`)
- **Invariants:** 2 and 3, for policies an operator adds.
- **Depends on:** `agent-os-contracts`
- **Test:** `cargo test -p agent-os-policy-dsl`. Compiled policies, before and after they are made smaller, are compared with the interpreter in `ir` and with Cedar written by hand. The gateway's tests compare the shipped policy with its migrated form for every combination of facts.
