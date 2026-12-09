# Contributing to AgentTaint

## Principles

Read [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before participating. Bug reports and
feature requests use the templates in `.github/ISSUE_TEMPLATE/`. Vulnerability
reports stay private: see [SECURITY.md](SECURITY.md).

1. Prefer correctness and tests over feature volume.
2. Never invent benchmark numbers or citations.
3. Do not upgrade INFERRED provenance to KNOWN.
4. Keep the core engine free of mandatory paid APIs.
5. Record failed approaches in `research_log/`.

## Development

```bash
make install            # editable install of every package plus dev tools
make test               # pytest; set PYTHONHASHSEED=0 to match CI
make lint               # ruff check
make typecheck          # mypy --strict
python3 -m ruff format --check packages integrations tests scripts
```

CI also runs the Postgres, Docker-sandbox and AgentDojo-adapter tests, which skip
locally unless `AGENTTAINT_TEST_POSTGRES_URL`, `AGENTTAINT_TEST_DOCKER=1` or the
`agentdojo` extra are set up (see `.github/workflows/ci.yml`). Keep tests offline:
no network calls or API keys.

Follow milestones in `docs/implementation_plan.md`.

## Pull requests

- Include tests for security-sensitive changes.
- Update `docs/limitations.md` when guarantees change.
- Do not claim Cedar / AgentDojo / dashboard capabilities that are not implemented.
