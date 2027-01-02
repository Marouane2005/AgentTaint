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

## Deciding on each file

```sh
agenttaint-sandbox run --spec spec.json --files /run/user/1000/files.sock --programs /srv/tool/bin
```

With `--files`, a granted path is only an upper limit. Before the program opens, creates, renames or removes a file in it, the sandbox asks at the socket and waits for the answer. The [gateway](../../README.md#files-of-a-command) is what usually listens there. Each side first sends a line with its contract version, then every question is a line with a `FileAccess` of the contracts and every answer is `true` or `false`:

```json
{"read":{"path":"/srv/tool/data.csv","sha256":"9f86…"}}
```

Two things hold together. The program's thread gives up the granted folders with a second set of Landlock rules, so the kernel refuses whatever it tries there on its own. And seccomp hands its file calls to process 1, which finds the file, asks about the one it found, opens exactly that one and gives the program the open descriptor. A link or a path in memory that is exchanged in between leads to the file that was asked about, or to nothing.

The gateway follows where content came from by what it allowed. So the sandbox does not ask about what the kernel would refuse anyway, such as emptying a file without write permission or moving something over a folder that is not empty. If old content is still there after an access that was to replace it, everything in the sandbox is killed.

If there is no answer within 30 seconds, the connection ends or the answering thread fails, everything in the sandbox is killed. If there is nobody at the socket, or it speaks another major version, the program does not start.

What is different for the program:

- Programs start only from the system's folders and from those named with `--programs`. These have to be in a read-only path, and are read without asking. A script in another folder is run as `sh script`.
- Extended attributes, `inotify`, Unix sockets, files without a name (`O_TMPFILE`) and exchanging two files are refused. `openat2` looks as if the kernel did not have it, and programs fall back to `openat`.
- Moving or linking a file between a granted folder and `/tmp` fails like between two disks. Programs copy then.
- Pipes, sockets and devices in a granted folder cannot be opened. `/proc/self/fd` leads to no granted file.

A granted path cannot be in the system's folders, `/run`, `/tmp` or `/dev/shm`, because every program may use those. The mode needs Landlock with truncation, which is in Linux 6.2 and later. `check` with the same options says whether it works.

What is not asked about: whether a file is there, its size, times and permissions, and changes to its times and permissions. A program can pass on a little that way. Reading and writing through a descriptor that is already open is not asked about again. `sandbox-ebpf` and `sandbox-microvm` do not have the mode, and refuse its options.

## How it works

The launcher starts itself again in two stages, so no code runs between `fork` and `exec`. Stage 1 creates the namespaces. Stage 2 is process 1 inside them: it builds the file system, gives up all privileges and starts the program. `constrain` runs this whole setup for the actual spec and stops right before the program would start. It does not guess from kernel versions.

The crate contains no `unsafe` code. System calls go through `rustix`, `nix`, `landlock`, `seccompiler` and [`seccomp-notify`](../seccomp-notify).

## Known limits

- The memory limit holds per process. Together, the processes can use up to `max_processes` times as much, except under `sandbox-ebpf`.
- If the launcher is killed with `SIGKILL` in the short moment before stage 2 has asked to die with it, the program keeps running, still inside the sandbox, until it ends.
- Some hosts turn off user namespaces for unprivileged users, and so do many containers. There the answer is `Unenforceable`. On Ubuntu 24.04 the setting is `kernel.apparmor_restrict_unprivileged_userns`.

---

- **Contract version:** `ContractVersion::CURRENT`
- **Invariants:** 11, and 2 for everything the host cannot enforce.
- **Depends on:** `agent-os-contracts`, `agent-os-seccomp-notify`
- **Test:** `cargo test -p agent-os-sandbox-process`. On a host without isolation, the tests check the refusal instead.
