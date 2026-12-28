# agent-os-sandbox-ebpf

A second layer around the [process sandbox](../sandbox-process), enforced by programs in the kernel. Linux on x86-64 only, and it needs root. Implements `SandboxBackend` as tier T2.

The process sandbox runs unchanged, as an ordinary user, in a control group of its own. The kernel programs act on that group. They know nothing of namespaces, so their rules still hold for a program that got out of the first layer.

There is no weaker mode. Without root, BPF LSM or the needed control groups, `constrain` returns `SandboxError::Unenforceable`, and nothing runs in the process sandbox alone.

## Use

```sh
sudo agenttaint-sandbox-ebpf check --spec spec.json
sudo agenttaint-sandbox-ebpf run --spec spec.json --denials denials.jsonl
```

The spec is the same as for `agenttaint-sandbox`, which has to be in the same folder. The program runs as the user who called `sudo`, or as `--user UID:GID`, and never as root. Supplementary groups are dropped.

## What it adds

| | |
|---|---|
| **Files** | Every file opened, truncated, renamed, linked, removed or given other permissions is checked against the granted paths, after links are resolved. |
| **Network** | `deny_all`: no IPv4 or IPv6 socket can be created. `proxy_only`: only TCP sockets, and they connect only to the proxy. |
| **Limits** | `memory_bytes` for all processes together, plus 16 MiB for the sandbox itself, without swap. `cpu_millis_per_second` can be a fraction of a processor, from 10 up. |
| **Reports** | What any layer refused, with the agent and session it belongs to. |

A denial is one line of JSON:

```json
{"denied":{"agent_id":"billing","session_id":"s1","timestamp_ms":1798439500122,"pid":2876497,"program":"cat","call":"openat","error":"ENOENT","path":"/srv/secrets/key"}}
```

`ENOENT` means that the path does not exist inside the sandbox. It is reported only for full paths outside of what was granted. `{"lost": 12}` at the end says how many denials came too fast to be kept.

## How it works

`constrain` creates the control group, sets the limits, loads the programs and then tries, from inside the group, to open a file, create a UDP socket and make a connection that must all fail. That the programs could be loaded does not prove that the kernel asks them. Then the process sandbox checks the spec.

The rules start when the process sandbox sets `no_new_privs`, the last thing it does before it gives up its own rights. The flag is inherited and cannot be cleared. When the launcher ends for any reason, the sandbox is killed and the programs are unloaded.

The Rust code contains no `unsafe`; `aya` loads the programs. They are written in C (`src/bpf/sandbox.bpf.c`), compiled by `build.rs`, and checked by the kernel's verifier when they are loaded. The kernel wants such programs to have a GPL-compatible licence, so that one file is under Apache-2.0 or GPL-2.0, at your choice.

An `open` in the sandbox takes about 0.4 µs longer than in the process sandbox alone, measured on one machine. While a sandbox runs, other programs on the host pay about 0.3 µs per `open` and 0.01 µs per system call, for the check that they are not in the group.

## Known limits

- The second layer covers files and IP connections. Unix sockets, signals, incoming connections and access to other processes are left to the first one. An escaped program could also create empty files.
- Paths are compared, not files. A path that is granted stays granted when something else is put there.
- Granted paths have at most 255 bytes.
- Reports are for people and logs, not for enforcement. A program can make a reported path differ from the one it asked for, but not hide that it was refused.
- At most 38 sandboxes run at once, because the kernel takes that many programs per hook.
- A launcher killed with `SIGKILL` leaves an empty control group, which the next run removes.

## Build and test

Building needs `clang` with the `bpf` target; set `CLANG` if it has another name. The host needs Linux 5.14 or later with `CONFIG_BPF_LSM` and type information (`/sys/kernel/btf/vmlinux`), and `bpf` in `/sys/kernel/security/lsm`. Many distributions leave it out; add it with the `lsm=` kernel parameter. It was tested on Linux 6.12.

```sh
AGENTTAINT_TEST_ROOT=1 cargo test -p agent-os-sandbox-ebpf   # uses sudo
```

Without the variable, the tests check only the refusal and the parts that need no root. On a kernel without BPF LSM, they check that nothing runs.

---

- **Contract version:** `ContractVersion::CURRENT`
- **Invariants:** 11, and 2 for everything the host cannot enforce.
- **Depends on:** `agent-os-contracts`; `agenttaint-sandbox` as a program.
