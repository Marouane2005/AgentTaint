# agent-os-scheduler

Keeps the agents of a session within bounds.

- **`Swarm`** limits how many agents a session starts and how deep they are nested, so that agents starting agents come to an end.
- **`Repeats`** notices an agent that does exactly the same again and again.
- **`Turns`** decides who is served next. Turns are shared by weight, first between the operator's agents and then between the agents each of them started. A crowd of helpers therefore takes turns from its own family and from nobody else, and no weight makes anyone wait forever.

Approvals, denials and revocations do not wait here: the gateway looks for them at every decision.

- **Contract version:** none; the limits are part of the gateway's configuration.
- **Invariants:** 13.
- **Depends on:** nothing in this workspace.
- **Test:** `cargo test -p agent-os-scheduler`
