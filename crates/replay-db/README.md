# agent-os-replay-db

Stores what a gateway was asked and what the world outside told it: the time, the approver's answers, random numbers, and whether a write worked. With it, the gateway's replay engine makes every decision again.

A recording is a file with one JSON object per line: a run for every start of the gateway, with its configuration, and a step for every request. A step says which events of the audit log it led to. `Recording` reads the file once, keeps an index of these numbers in memory and fetches single steps from any place.

`Recorder` returns once a step is on disk. An unfinished line at the end is what an interrupted write left, and is dropped.

**The recording holds everything the agent read and wrote, in clear text unless the gateway has `privacy` configured.** Only the user of the gateway can open it. It has no signature: a replay compares it with the audit log, which has one.

- **Contract version:** none; the steps are the gateway's own.
- **Invariants:** 12, together with `gateway`.
- **Depends on:** nothing in this workspace.
- **Test:** `cargo test -p agent-os-replay-db`
