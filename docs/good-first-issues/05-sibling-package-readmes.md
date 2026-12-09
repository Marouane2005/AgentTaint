# Give the other PyPI packages a short README

**Suggested labels:** `good first issue`, `packaging`

## Context

`pip install agenttaint` uses `packages/cli/README.md` as its PyPI description.
The other packages published by `.github/workflows/publish.yml` (`agenttaint-core`,
`agenttaint-provenance`, `agenttaint-risk`, `agenttaint-policy`, `agenttaint-audit`,
`agenttaint-reconstruction`, `agenttaint-agent-sdk`, `agenttaint-mcp-proxy`,
`agenttaint-benchmark`, `agenttaint-api`, the mock integrations, and
`agenttaint-pro`) have no `readme` field, so their PyPI pages show only the
one-line `description` in `pyproject.toml`.

## Done when

- Each of those packages has a README of a few paragraphs: what the package is,
  that it is part of AgentTaint, and absolute links to the repository, the
  quickstart and the changelog.
- Image links, if any, are absolute `https://` URLs. Do not add new benchmark
  numbers.
- `pyproject.toml` sets `readme` to that file, and `python -m build` plus
  `twine check` succeeds for one package as a sample (for example
  `agenttaint-core`).
