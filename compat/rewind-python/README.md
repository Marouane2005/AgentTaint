# Cases of the Python REWIND

The [REWIND layer](../../docs/REWIND_LAYER.md) of the gateway is a port of [REWIND](https://github.com/Marouane2005/rewind). These cases show that both decide alike.

| File | Holds |
|---|---|
| `vectors.json` | A contract, changes to it, and 403 cases with the answers of the reference. |
| `reference.py` | Runs the cases through the reference, and writes its answers or compares them. |

A case is a contract that is or is not valid, a rule, a path, a source, an answer to classify, or a scenario: steps on a journal, each with whether it was refused and the state it led to.

## Tests

`cargo test -p agent-os-rewind --test parity` compares the port with the recorded answers. It needs no Python. To ask the reference again, name a Python that can import it; without that, this part is skipped:

```sh
python3 -m venv rewind-venv
rewind-venv/bin/pip install ./rewind      # a checkout of commit b3aae29
AGENTTAINT_REWIND_PYTHON=$PWD/rewind-venv/bin/python cargo test -p agent-os-rewind --test parity
```

`python reference.py` records the answers of another release.

## Origin and licence

The answers were made with REWIND 0.6.0, commit `b3aae29`. Copyright 2026 Marouane El Aasri, under the Apache License 2.0 like this repository; see [`LICENSE`](../../LICENSE) and [`NOTICE`](NOTICE). `reference.py` calls that package and contains none of it.
