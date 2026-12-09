# Add a delete control on the waitlist admin page

**Suggested labels:** `good first issue`, `dashboard`

## Context

`DELETE /api/v1/admin/waitlist/{email}` already removes one signup when the
request carries `X-AgentTaint-Admin`. The page at `apps/dashboard/src/app/admin/waitlist/page.tsx`
lists signups and exports CSV, and has no delete control. The privacy policy
says a person can ask for their signup to be deleted.

## Done when

- Each row has a delete action that calls the existing endpoint with the token
  already held in the page.
- The operator confirms before the request is sent.
- A 404 or 401 is shown as an error, and a success removes that row from the
  table without a full reload.
- A dashboard test covers the confirm-and-delete path with a mocked `fetch`.
