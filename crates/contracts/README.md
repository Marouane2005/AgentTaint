# agent-os-contracts

The versioned types and traits that every other crate uses to talk to each other: actions, provenance, decisions, approvals, audit events, capabilities, sandbox specifications, and the `TaintAnalyzer`, `PolicyEngine`, `AuditSink`, `SemanticScorer` and `SandboxBackend` traits.

- **Contract version:** defines `ContractVersion::CURRENT`. A new optional field is a minor version. Removing a field or changing its meaning is a major version.
- **Invariants:** 16 (unknown major versions do not decode), 4 (joining labels never adds trust), and the attenuation check behind 10.
- **Depends on:** no other workspace crate.
- **Test:** `cargo test -p agent-os-contracts`
