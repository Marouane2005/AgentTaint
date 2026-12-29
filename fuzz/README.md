# Fuzz targets

One for every place where the platform reads something that an attacker, or a broken program, can write. CI runs each for a minute on every change and for half an hour every night, and keeps what it learnt.

| Target | Reads | Beyond not crashing |
|---|---|---|
| `argument` | URLs, paths, commands, recipients, JSON | What only an untrusted page said is never `KNOWN`. The same question gets the same answer. |
| `audit_log` | A signed log with changed bytes | Only the original verifies. |
| `contracts` | Every contract as JSON | What decodes means the same after encoding. |
| `graphql` | Queries in documents and envelopes | Knowing that it is GraphQL never shows fewer fields. |
| `http` | Requests and responses on the wire | With nothing trusted, no request is released. |
| `lsp` | An editor's messages | |
| `machine` | The files a microVM sends back | Nothing outside the writable folder changes. |
| `mcp` | JSON-RPC from both sides | No call is passed on without an event. |
| `policy` | Policies in both languages | Cedar accepts whatever the checker accepts. |
| `policy_bundle` | Signed policy bundles, and their content once it is signed | Nothing unsigned is accepted. What can be signed can be loaded, and only with the right key. |
| `receipt` | Receipts of anchors, and answers of a timestamp authority | Nobody but the authority can say another time. |
| `recording` | The file a replay reads | |
| `sandbox_spec` | Sandbox specs | No accepted spec grants `/` or climbs with `..`. |
| `tokens` | Approvals, stops, capabilities, ID tokens | Nothing unsigned is accepted. |
| `workspace` | What an agent asks of its folder | Nothing outside it is released. |

```sh
rustup toolchain install nightly && cargo install cargo-fuzz
cargo +nightly fuzz run --target x86_64-unknown-linux-gnu policy fuzz/corpus/policy fuzz/seeds/policy -- -max_total_time=60
```

New inputs go to `corpus/`, which is not in the repository. When a target finds something, fix it and add the input to `seeds/`, so that every later run starts with it.
