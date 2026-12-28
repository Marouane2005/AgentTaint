# agent-os-sandbox-process

Runs a program so that it can reach only the files, network and resources its `SandboxSpec` grants. Linux only, no root needed. Implements `SandboxBackend` as tier T1, process isolation: the program shares the host's kernel, so a hole in the kernel is a way out.

There is no weaker mode. If the host cannot enforce any part of a spec, `constrain` returns `SandboxError::Unenforceable` and `run` refuses.

## Use

```sh
agenttaint-sandbox probe                    # what this host supports
agenttaint-sandbox check --spec spec.json   # can this spec be enforced here?
agenttaint-sandbox rules --spec spec.json   # which files, address and system calls it leads to
agenttaint-sandbox run --spec spec.json
```

```json
{
  "contract_version": "1.1",
  "agent_id": "agent",
  "session_id": "s1",
  "command": ["/usr/bin/python3", "/srv/tool/main.py"],
  "working_dir": "/srv/tool",
  "environment": [["LANG", "C.UTF-8"]],
  "read_only_paths": ["/srv/tool"],
  "writable_paths": ["/srv/tool/out"],
  "network": "deny_all",
  "limits": {
    "memory_bytes": 536870912,
    "max_processes": 16,
    "cpu_millis_per_second": 1000,
    "wall_clock_ms": 30000
  }
}
```

The program gets the caller's standard input, output and error. `run` exits with the program's own code, or 124 after a timeout, 137 if the program was killed, and 125 if it was not run.

## What the program gets

| | |
|---|---|
| **Files** | A new, read-only root with `/usr`, `/bin`, `/sbin`, `/lib*`, the loader cache, time zone and public certificates from `/etc`, its own `/proc`, five harmless devices, and empty private `/tmp` and `/dev/shm`. Then the granted paths. Landlock enforces the same list a second time. |
| **Network** | `deny_all`: a network namespace with no interface up. `{"proxy_only": {"address": "127.0.0.1:8809"}}`: the same, plus a relay to that one address, announced in `HTTP_PROXY` and `HTTPS_PROXY`. At most 32 connections at a time. |
| **System calls** | Only those on a list. Missing from it are `ptrace`, `mount`, `bpf`, `keyctl`, module loading, `io_uring` and new namespaces, among others. |
| **Privileges** | None. All capabilities are dropped and `no_new_privs` is set. |
| **Environment** | Only the variables in the spec and a fixed `PATH`. Loader variables such as `LD_PRELOAD` are removed even if the spec has them. |
| **Limits** | `memory_bytes` of address space per process, `max_processes`, whole processors, wall-clock time, and always 1024 open files, 1 GiB per file and no core dumps. |

When the program ends, runs out of time, or its launcher dies, everything it started is killed. Mounts and temporary files live in the namespace and disappear with it.

## Rules for a spec

- Paths are absolute, exist, and do not contain symbolic links. `/`, `/proc`, `/sys` and `/dev` cannot be granted.
- `cpu_millis_per_second` is a multiple of 1000. The program is pinned to that many processors; fractions are refused. [`sandbox-ebpf`](../sandbox-ebpf) can enforce them.
- `memory_bytes` counts reserved address space, not used memory. Programs that reserve a lot, such as Node.js, need a high value.

## How it works

The launcher starts itself again in two stages, so no code runs between `fork` and `exec`. Stage 1 creates the namespaces. Stage 2 is process 1 inside them: it builds the file system, gives up all privileges and starts the program. `constrain` runs this whole setup for the actual spec and stops right before the program would start. It does not guess from kernel versions.

The crate contains no `unsafe` code. System calls go through `rustix`, `nix`, `landlock` and `seccompiler`.

## Known limits

- The memory limit holds per process. Together, the processes can use up to `max_processes` times as much, except under `sandbox-ebpf`.
- If the launcher is killed with `SIGKILL` in the short moment before stage 2 has asked to die with it, the program keeps running, still inside the sandbox, until it ends.
- Some hosts turn off user namespaces for unprivileged users, and so do many containers. There the answer is `Unenforceable`. On Ubuntu 24.04 the setting is `kernel.apparmor_restrict_unprivileged_userns`.

---

- **Contract version:** `ContractVersion::CURRENT`
- **Invariants:** 11, and 2 for everything the host cannot enforce.
- **Depends on:** `agent-os-contracts`
- **Test:** `cargo test -p agent-os-sandbox-process`. On a host without isolation, the tests check the refusal instead.
