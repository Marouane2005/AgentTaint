# policy-backend-ebpf

Compiles the rules of a [policy](../policy-dsl) that the kernel can decide, so that [`sandbox-ebpf`](../sandbox-ebpf) enforces them inside a program that already runs. The rest stays with the gateway.

```policy
block no-secrets when operation in [file_open, file_write] and path is "/srv/project/secrets";
block no-curl when operation is shell_exec and program is "/usr/bin/curl";
block no-tainted-files when operation is file_open and path_root is tainted;
```

```sh
$ agenttaint-policy-ebpf team.policy --agent billing
no-secrets: kernel: read, write
no-curl: kernel: run
no-tainted-files: user space: read: the kernel does not know where the parts of an action came from
```

This needs no rights and changes nothing.

## What goes to the kernel

| Action | In a policy | The kernel compares |
|---|---|---|
| `read` | `file_open` | `path` |
| `write` | `file_write` | `path` |
| `run` | `shell_exec` | `program` |
| `connect` | `http_request` | `destination_port`, and `some` or `every destination` |

`operation`, `agent`, `and`, `or` and `not` work everywhere.

- **Only refusals.** `block` and `guard` rules are compiled. `allow`, `confirm` and `permit` never reach the kernel, so a policy cannot loosen a sandbox.
- **Exactly or not at all.** A rule is enforced for a kind of action if its condition has a definite answer for every such action. If not, it is left to the gateway for that kind, with the reason. What the kernel refuses, the gateway's engine refuses too.
- **Names the kernel cannot compare.** A host name, a program without its full path or an address in an unusual form could be another name for the same thing. A rule whose answer depends on one is left to the gateway.
- **Never cut short.** A policy that needs more than 4096 entries is refused as a whole. Every path, program and address that a rule compares with takes at least one, and every address is combined with every port.

A rule on `path` alone also covers commands and requests that name the path, which only the gateway sees. Add the operation to say what is meant.

## Layout

The programs in `sandbox.bpf.c` look the answer up in a longest-prefix map. `compile` lists its entries. The loader puts the number of the slot, which holds one version of the rules, before every key.

| Byte | Is |
|---|---|
| 0 | the class: 1 `read`, 2 `write`, 4 `run`, 8 `connect`, 16 and 32 for folders with something in them that must not be read or written |
| 1… | what is compared |

The value is the number of the rule that refuses, from 1, or 0 if none does. With several, it is the first in the file.

- **Files:** the path and `/`, so that the entry counts for everything below it, up to the next longer one. The answer changes only at paths that a rule names, so one entry for each of them holds any combination of `and`, `or` and `not`.
- **Programs and folders above a refused path:** the path and `//`, which matches this path only. Moving such a folder would take what is in it out of reach of the rule.
- **Connections:** a byte that says what follows (1 address and port, 2 address, 3 port, 4 nothing) and that, with addresses in IPv6 form. The first that is there counts. An entry with byte 5 has the rule that refuses every connection.

Every class with rules has an entry for all that no rule names. So the kernel can tell "no rule" from "the rules are gone", and refuses in the second case.

---

- **Contract version:** `ContractVersion::CURRENT` (`POLICY_SCHEMA`)
- **Invariants:** 2 and 11
- **Depends on:** `agent-os-contracts`, `agent-os-policy-dsl`
- **Test:** `cargo test -p agent-os-policy-backend-ebpf`. Random policies and actions are compared with the gateway's Cedar and taint engines and with the interpreter in `policy-dsl`. The tests of `sandbox-ebpf` ask the real kernel.
