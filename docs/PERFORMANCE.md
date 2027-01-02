# Performance

`scripts/bench.sh` runs every benchmark in a short form and compares the results with the targets below. It takes about a minute once everything is built, and fails if a target is missed. `scripts/bench.sh --full` measures for longer; the numbers here are from it.

## Results

| Metric | Target | Measured | |
|---|---|---|---|
| MCP decision, 1 to 64 tenants at once, p50 | ≤ 2 ms | 0.65 ms | met |
| MCP decision, 1 to 64 tenants at once, p99 | ≤ 10 ms | 0.85 ms | met |
| HTTP request through the egress proxy, p99 | ≤ 10 ms | 2.1 ms | met |
| Policy decisions on one core | ≥ 10,000/s | 4,438/s | **missed** |
| Analysis of a 64 KiB argument, slowest shape, p99 | ≤ 5 ms | 8.1 ms | **missed** |
| Audit append, on disk, p99 | ≤ 1 ms | 0.18 ms | met |
| SDK round trip, Rust, p99 | ≤ 10 ms | 0.83 ms | met |
| SDK round trip, Python, p99 | ≤ 10 ms | 0.90 ms | met |
| SDK round trip, Go, p99 | ≤ 10 ms | 0.89 ms | met |
| Replay, against real time | ≥ 10× | 239× | met |

Measured on 2 January 2027 on a virtual machine (KVM) with 8 cores of an Intel Xeon (Sapphire Rapids, family 6 model 207), 16 GB of memory, a virtual disk with ext4 and Linux 6.12. Other programs were running on it. It was one run, so expect the p99 values to move: in short runs, the 64 KiB argument had 5.9 to 8.4 ms.

**This disk is fast.** Overwriting one block and syncing it takes 0.02 ms, which suggests that the host answers from a cache. Every decision waits for such a sync, so on another disk the append, HTTP and SDK times are higher. The benchmark of the append prints what a single sync takes on yours.

## The 64 KiB argument

Only text with letters outside ASCII misses the target: 5.6 ms at p50, and 7.6 to 8.1 ms at p99. The other shapes take at most 4.7 ms at p99. Such text is also compared without its accents and with letters that look Latin as the Latin ones, so that `еvil.example` with a Cyrillic letter is found. That is a second pass over the whole argument. Before that check, the same text took 2.2 to 2.5 ms at p50.

## Policy throughput

An allowed action takes about 0.15 to 0.18 ms, or 5,500 to 6,700 decisions per second. One that is held or blocked takes about 0.3 ms, because Cedar is asked twice: whether the action may run, and then whether it may run with an approval. The figure in the table is for an equal share of two allowed, one held and one blocked action.

This does not endanger the latency targets, since the policy is a fraction of a millisecond of each decision. It limits how many decisions one core can make for many agents.

## What is measured

| Benchmark | What it does |
|---|---|
| `taint-engine`, `argument` | Analyses one 64 KiB argument in eight shapes, against a session that has read ten pages. |
| `gateway`, `policy` | Evaluates requests that the taint engine has analysed, on one thread. |
| `gateway`, `tenants` | 1, 16 and 64 gateways at once, each with an agent that pauses 100 ms between calls. The script keeps their logs in memory, because 64 logs on one disk would measure the disk. [Numbers with a disk](../crates/gateway/README.md). |
| `gateway`, `http` | Sends requests through the egress proxy to a server on the same machine. The target is for what the proxy adds; the whole round trip is compared with it, which is stricter. Without the proxy it takes 0.06 ms at p50. |
| `audit-log`, `append` | Appends records of 900 bytes, one after the other. Each is synced before the next. |
| `gateway`, `sdk` | Asks a gateway in another process over its socket, from Rust. `sdks/python/benches` and `sdks/go/benches` do the same. |
| `gateway`, `replay` | Records 1,000 decisions, then opens the recording and makes them again. |

**Real time of a replay.** The session is recorded without pauses, and 100 ms are added for each call, as for the agents of `tenants`. Few agents are that fast, so real sessions replay faster than the table says. Against the same session without any pause, a replay is 2.4 times as fast.

## Not measured

There is no benchmark for the targets that need a kernel or a virtual machine of their own: overhead per system call and the start of a microVM. The start of the process sandbox, 100 agents on one node and the delay of the dashboard have none either.
