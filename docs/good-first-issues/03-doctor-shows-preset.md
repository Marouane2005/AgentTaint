# Have `agenttaint doctor` name the policy preset

**Suggested labels:** `good first issue`, `cli`

## Context

`agenttaint init --preset strict|balanced|permissive` copies a packaged policy
into `policies/provenance_policy.yaml`. `agenttaint doctor` checks that the file
loads (`packages/cli/src/agenttaint_cli/main.py`, `cmd_doctor`) and does not say
which preset it matches, or that it matches none of them.

The packaged presets are `agenttaint_core.paths.PRESETS` /
`packaged_preset`.

## Done when

- `doctor` prints one line: the preset name when the policy file's bytes equal
  a packaged preset, or "custom policy (does not match a preset)" otherwise.
- A unit test covers a fresh `init --preset balanced` directory and a file that
  has been edited by one byte.
- The command stays read-only: it does not rewrite the policy.
