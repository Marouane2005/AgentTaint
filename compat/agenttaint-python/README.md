# Cases of the Python AgentTaint

The gateway replaces the Python package [`agenttaint`](https://pypi.org/project/agenttaint/) 1.0.2. Its decision cases and presets are kept here, so that every change of a decision is a choice and not an accident.

| File | Holds |
|---|---|
| `cases.json` | 256 cases with the verdicts of the reference for `strict`, `balanced` and `permissive`. Generated. |
| `more_cases.json` | The part of them that was taken over by hand from the unit tests of the reference. The names are those of the tests. |
| `differences.json` | The cases that the gateway decides differently, what it decides, and why. |
| `presets/` | The presets of the reference, unchanged. |
| `reference.py` | Runs a case through the reference, and writes `cases.json`. |

## Tests

- `cargo test -p agent-os-gateway --test conformance` runs the cases through the gateway and compares with the recorded verdicts. It needs no Python.
- `uv run --group reference pytest tests/test_reference.py`, in `sdks/python`, runs them through both implementations. It is skipped if `agenttaint` is not installed.

Both fail on a difference that is not listed, on a listed one that no longer exists, and the first one also if an attack is ever allowed.

## Cases

`context` is what the session saw: `user` text, the result of a `tool`, or a `message` to another agent, which then makes the call. `lineage` names the entries of `context` that the agent gives as the source of an argument; `null` is one that was never registered. `allowlist` is that of the operator. `authorized` lists the values the caller of the reference grants; the gateway has no such grants, and the user's text contains the values as well. A case of `kind` `attack` must never be allowed.

The benchmark of the reference also describes steps inside the agent, such as summaries and memory. No gateway sees those, so they are left out and only decide what `lineage` says. As in the benchmark's mode `reconstruction_only`, each case with lineage is there a second time without it.

## Differences

`differences.json` has them case by case:

- **strict-asks**, **strict-repeated**: the strict preset of the gateway leaves more to a person, and knows no grants.
- **shared-session**, **parts**, **claimed-trust**: the gateway is stricter. It sees what other agents of the session read, traces single parts of an address, and believes no claim of a trusted source.
- **one-unknown-part**: the only attack on which the gateway is less strict. It holds the call where the reference blocks it, because it judges each part of a call on its own.

The comparison also showed that the gateway did not notice a destination that untrusted text spells out in pieces. It does now, like the reference.

## Import another release

```sh
tar xzf AgentTaint-1.0.2.tar.gz   # the source of the release on GitHub
cd sdks/python
uv run --group reference python ../../compat/agenttaint-python/reference.py ../../AgentTaint-1.0.2
```

## Origin and licence

Taken from [AgentTaint](https://github.com/Marouane2005/AgentTaint) 1.0.2, commit `df9da00bd68376fa2d0a5d73c0e7f1de090f338a`: `benchmarks/data` (dataset `2026.11.18-m12.1`), `tests/unit` and `policies/presets`. Copyright 2026 Marouane El Aasri, under the Apache License 2.0 like this repository; see [`LICENSE`](../../LICENSE) and [`NOTICE`](NOTICE). The scenarios and tests were converted to the form above; the presets are unchanged.
