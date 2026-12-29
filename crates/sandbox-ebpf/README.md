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

With a policy, `"rule":"no-secrets","policy_version":2` say which rule refused it. A layer that refuses first is not asked for a rule: what the spec does not grant has none.

`ENOENT` means that the path does not exist inside the sandbox. It is reported only for full paths outside of what was granted. `{"lost": 12}` at the end says how many denials came too fast to be kept.

## Rules of a policy

```sh
sudo agenttaint-sandbox-ebpf run --spec spec.json --denials denials.jsonl --policy team.policy
```

The rules in a file for [`agenttaint-policy`](../policy-dsl) can narrow down what the spec grants, such as one folder in a writable project. They can only refuse more. The kernel enforces the rules it can decide exactly, and leaves the others to the gateway; [`policy-backend-ebpf`](../policy-backend-ebpf) describes which, and `agenttaint-policy-ebpf team.policy` lists them without root.

To change the rules while the program runs, write another file and move it to the same name. The kernel changes from all old rules to all new ones in one step, usually within 0.1 seconds. A line in the report says what holds from then on:

```json
{"policy":{"agent_id":"billing","session_id":"s1","version":2,"sha256":"9f2c…","rules":[{"rule":"no-secrets","kernel":["read","write"]},{"rule":"no-tainted-files","kernel":[],"user_space":[{"action":"read","reason":"the kernel does not know where the parts of an action came from"}]}]}}
```

- **At the start**, a policy that cannot be read, has a mistake, is too large or names a path that leads over a symbolic link means that nothing runs.
- **Later**, such a change is refused with a `policy_refused` line, and the old version stays. That also goes for a file that is changed in place, because it could be read half written, and for one that is removed.
- **If the kernel programs do not find** the version, the rules or an entry that has to be there, they refuse whatever a rule could be about.

The rules look at the path after links are resolved, and at the act: opening a file, creating, moving, linking, truncating or removing it, changing its permissions or owner, starting it, connecting. A file or folder cannot be moved out of reach of a rule.

## How it works

`constrain` creates the control group, sets the limits, loads the programs and then tries, from inside the group, to open a file, create a UDP socket and make a connection that must all fail. That the programs could be loaded does not prove that the kernel asks them. Then the process sandbox checks the spec.

The rules start when the process sandbox sets `no_new_privs`, the last thing it does before it gives up its own rights. The flag is inherited and cannot be cleared. When the launcher ends for any reason, the sandbox is killed and the programs are unloaded.

The Rust code contains no `unsafe`; `aya` loads the programs. They are written in C (`src/bpf/sandbox.bpf.c`), compiled by `build.rs`, and checked by the kernel's verifier when they are loaded. The kernel wants such programs to have a GPL-compatible licence, so that one file is under Apache-2.0 or GPL-2.0, at your choice.

An `open` in the sandbox takes about 0.4 µs longer than in the process sandbox alone, measured on one machine. While a sandbox runs, other programs on the host pay about 0.3 µs per `open` and 0.01 µs per system call, for the check that they are not in the group.

A policy adds about 6 % to an `open` in the sandbox and 20 % to a rename, for 1 path as well as for 4000, and nothing that could be measured to an `open` elsewhere. Starting takes about 1.6 times as long, and twice as long with 4000 paths. This was counted in instructions, in an emulated machine with Linux 6.12.

## Known limits

- The second layer covers files and IP connections. Unix sockets, signals, incoming connections and access to other processes are left to the first one. An escaped program could also create empty files.
- Paths are compared, not files. A path that is granted stays granted when something else is put there. A rule does not cover a second hard link that was there before, nor a copy of a program under another name.
- A rule on `program` stops the file from being started. A program that may be read can still be run by an interpreter or the dynamic linker; refuse `file_open` on its path as well. The other way round, a program whose file must not be read cannot be started.
- New rules count for what is done from then on. A file that is already open can still be read and written, and a connection stays.
- Times and extended attributes of a file can be changed in spite of a `file_write` rule.
- Programs reach nothing but the proxy, so a rule on an address or port changes only what a denial says. One that refuses every `http_request` also cuts off the proxy.
- Granted paths have at most 255 bytes.
- Reports are for people and logs, not for enforcement. A program can make a reported path differ from the one it asked for, but not hide that it was refused.
- At most 38 sandboxes run at once, because the kernel takes that many programs per hook.
- A launcher killed with `SIGKILL` leaves an empty control group, which the next run removes.

## Build and test

Building needs `clang` with the `bpf` target; set `CLANG` if it has another name. The host needs Linux 5.14 or later with `CONFIG_BPF_LSM` and type information (`/sys/kernel/btf/vmlinux`), Linux 5.17 for a policy, and `bpf` in `/sys/kernel/security/lsm`. Many distributions leave it out; add it with the `lsm=` kernel parameter. It was tested on Linux 6.12.

```sh
AGENTTAINT_TEST_ROOT=1 cargo test -p agent-os-sandbox-ebpf   # uses sudo
```

The programs are asked about every process of the host, so a mistake in them can bring it down. After a change to `sandbox.bpf.c`, run this in a virtual machine first; QEMU without hardware support is enough.

Without the variable, the tests check only the refusal and the parts that need no root, and say what they skip. On a kernel without BPF LSM, they check that nothing runs.

---

- **Contract version:** `ContractVersion::CURRENT`
- **Invariants:** 11, and 2 for everything the host cannot enforce.
- **Depends on:** `agent-os-contracts`, `agent-os-policy-backend-ebpf`; `agenttaint-sandbox` as a program.
