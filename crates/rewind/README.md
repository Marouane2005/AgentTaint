# agent-os-rewind

The rules of the [REWIND layer](../../docs/REWIND_LAYER.md): what a contract says about a call, which steps a journaled call can take, what an operator can record about it, and how one is compensated.

A port of [REWIND](https://github.com/Marouane2005/rewind) 0.6.0, commit `b3aae29`. Copyright 2026 Marouane El Aasri, Apache License 2.0, like this repository.

`Contract` checks a call and derives its business key. `Ledger` is what the journal's events add up to; it checks each `Event` before it is written and again when it is read. `Fence` is the lease of the one writer. `prepare` and `classify` derive a compensating request and read its answer. `report` is for the operator.

The crate writes no log and sends nothing. The gateway appends the events to the audit log and does the forwarding.

- **Contract version:** the events are the payload of `call_journaled`, since 1.9. The format of a server's contract has a version of its own, `contract_version` 1.
- **Invariants:** 6, together with `audit-log` and `gateway`.
- **Depends on:** `contracts`
- **Test:** `cargo test -p agent-os-rewind`. It compares with the [recorded answers](../../compat/rewind-python) of the Python REWIND, and with REWIND itself if `AGENTTAINT_REWIND_PYTHON` names a Python that can import it.
