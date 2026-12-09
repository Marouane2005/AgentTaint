# Read the console version chip from the API

**Suggested labels:** `good first issue`, `dashboard`

## Context

`GET /api/v1/health` returns `version` (the `agenttaint-api` package version).
The console chip in `apps/dashboard/src/components/Shell.tsx` is the literal
string `AgentTaint 1.0.1` when the API is not in demo mode, so the next release
will show a stale version until someone edits the component.

## Done when

- The non-demo chip shows `AgentTaint` plus the `version` from
  `/api/v1/health`.
- If that request fails, the chip stays `AgentTaint` with no version, and the
  rest of the console still renders.
- A component test covers both the successful version and the failed request.
  Do not hardcode a future version into the fallback.
