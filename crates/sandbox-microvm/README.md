# agent-os-sandbox-microvm

Runs the [process sandbox](../sandbox-process) in a virtual machine of its own, made for one program and thrown away with it. Linux on x86-64 with `/dev/kvm`. Implements `SandboxBackend` as tier T3, with [Firecracker](https://firecracker-microvm.github.io) or [Cloud Hypervisor](https://www.cloudhypervisor.org) as the monitor.

A program has to break out of the process sandbox, then take over the guest's kernel, and then the monitor, which is confined itself. Only then is it where a program of the other tiers starts.

There is no weaker mode. Without KVM, or if a part of the machine is missing, `constrain` returns an error, and nothing runs in another sandbox instead.

## Use

```sh
export AGENTTAINT_MICROVM=machine.json        # or --machine machine.json
agenttaint-sandbox-microvm probe              # what is there and what is missing
agenttaint-sandbox-microvm run --spec spec.json
```

The spec and the exit codes are those of `agenttaint-sandbox`. The machine file says what machines are made of. Relative paths start at its folder:

```json
{
  "monitor": {"firecracker": "firecracker-v1.19.0-x86_64"},
  "kernel": "vmlinux",
  "system": "system.squashfs",
  "guest": "guest"
}
```

| Key | |
|---|---|
| `monitor` | `{"firecracker": PATH}` or `{"cloud_hypervisor": PATH}`. Tested with Firecracker 1.19 and Cloud Hypervisor 55. |
| `kernel` | An uncompressed kernel (`vmlinux`). |
| `system` | A disk image with the programs that can be run: `/usr`, `/bin`, `/lib` and so on. Never written to. |
| `guest` | A folder with `agenttaint-microvm-guest` and `agenttaint-sandbox`, both linked statically. |
| `snapshot` | Optional, see below. |
| `patience_ms` | How long the machine may take to start, 10000 if left out. The program's own time starts later. |

For workspace commands, set `"sandbox": "agenttaint-sandbox-microvm"` in the `workspace` part of the gateway's configuration, and `AGENTTAINT_MICROVM` in the gateway's environment.

### The parts

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl -p agent-os-sandbox-microvm -p agent-os-sandbox-process
mkdir guest && cp target/x86_64-unknown-linux-musl/release/agenttaint-{microvm-guest,sandbox} guest/
mksquashfs FOLDER system.squashfs -all-root    # any folder that holds a small system
```

The kernel needs all of this built in, not as modules: `VIRTIO_BLK`, `VIRTIO_VSOCKETS`, `VIRTIO_MMIO` and `VIRTIO_MMIO_CMDLINE_DEVICES` (Firecracker), `VIRTIO_PCI` and `PVH` (Cloud Hypervisor), `ACPI`, `BLK_DEV_INITRD`, `DEVTMPFS`, `TMPFS`, `OVERLAY_FS`, the file system of the image, `USER_NS`, `PID_NS`, `NET_NS`, `IPC_NS`, `UTS_NS`, `SECCOMP_FILTER`, `SECURITY_LANDLOCK` with `landlock` in `LSM`, and `VMGENID` for snapshots. Leave out what is not needed, such as `IPV6_SIT`. It was tested with Linux 6.12.

## How it works

The machine has a processor, memory, a read-only disk and a vsock device. **It has no network interface.** The host asks the monitor for a machine, connects to the guest program over vsock, and gives it one order: the spec, the granted files, the time, random numbers, and a number drawn for this order. The guest unpacks the files, has the process sandbox check the spec, and answers with the number, the agent and the session. Anything else ends the machine.

- **Files** are copied into the machine's memory. Afterwards, those that changed below a writable grant come back. The list comes from a guest that may have been taken over, so the host accepts only paths that were writable, follows no link, limits the amount and drops set-user-ID bits.
- **The proxy** of a `proxy_only` spec is reached through vsock. The guest cannot name an address: whatever it sends there goes to the one proxy of its own spec.
- **The monitor** runs as the calling user, confined with Landlock to its own folder, the parts above, `/dev/kvm` and the system's libraries. It opens no TCP port. It is killed when its launcher ends for any reason, including `SIGKILL`.

### Snapshots

```sh
agenttaint-sandbox-microvm snapshot warm --memory-mib 1024    # then "snapshot": "warm"
```

A machine that starts from a snapshot does not boot. The snapshot is taken **before the machine has an order**, and a guest accepts one only: so no snapshot holds an agent, a session or a file, and every machine that starts from one learns who it works for in the same way as a new one. What the log says about a program's origin does not change.

- The guest notices that it is a copy and draws new random numbers. If the monitor or the kernel lacks a VM generation ID, `snapshot` refuses.
- A snapshot is for one state of the parts. After any of them has changed, machines are refused until there is a new one.
- A spec that needs more memory or processors than the snapshot has starts a new machine.
- Whoever can write to the folder decides what runs in the machines. It is created for its owner only.

## Known limits

- Granted files take up memory twice: they are copied. Grant what is needed, not a whole disk. For a large folder with many small commands, tier T1 or T2 is faster.
- What changes on the host during the run is not seen in the machine. If both sides change a file, the machine's version stays.
- Sockets, pipes and devices in granted folders are left out. Hard links arrive as separate files.
- A machine that has to be ended from outside brings nothing back. A program that ran into `wall_clock_ms` is ended from inside, and its files are kept.
- `cpu_millis_per_second` has to be whole processors, as in tier T1. A machine has an even number of them, or one; the program gets what its spec says.
- After `SIGKILL`, the launcher's temporary folder stays behind, without any granted file in it.
- A backend used as a library ties the machine to the thread that called `constrain`.

## Test

```sh
cargo test -p agent-os-sandbox-microvm                                          # any host
AGENTTAINT_MICROVM=machine.json cargo test -p agent-os-sandbox-microvm          # with /dev/kvm
```

**Without `/dev/kvm`, no test starts a machine, and each says so.** They then check that nothing runs. The protocol, identity, files, monitor requests and snapshot rules are tested without KVM, with the real guest program on Unix sockets and a script in place of the process sandbox.

With KVM, the machines have to pass the same [conformance suite](../../conformance/sandbox/mod.rs) as the other tiers. So far they have done so with both monitors on an emulated host only: QEMU imitating an AMD processor with virtualisation. They have not been run on real hardware yet, and no start-up times were measured. On a host that is virtual itself, set `AGENTTAINT_SLOWER=20` to stretch the time limits, and `patience_ms` as well.

---

- **Contract version:** `ContractVersion::CURRENT`
- **Invariants:** 11, and 2 for everything the host cannot enforce.
- **Depends on:** `agent-os-contracts`; `agenttaint-sandbox` as a program, inside the machine.
