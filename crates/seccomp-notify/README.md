# agent-os-seccomp-notify

A safe wrapper around seccomp user notification: a thread hands over some of its system calls, and another one answers them. It can let a call go on, end it with an error, or give the caller an open file. The [process sandbox](../sandbox-process) decides on files with it.

This is the only crate with `unsafe` code. It has seven such blocks, each a single system call or the descriptor that one returned, and none of them depends on what the caller passes in. Everything else in the workspace forbids `unsafe`.

Letting a call go on is not a permission, because its arguments can change until the kernel reads them. Use it only where the kernel refuses the rest by itself.

- **Contract version:** none. It deals with the kernel only.
- **Depends on:** no other workspace crate. Linux 5.19 or later.
- **Test:** `cargo test -p agent-os-seccomp-notify`
