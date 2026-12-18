---
id: 059
title: Show introspection disabled and unavailable on the endpoint row
status: open
type: afk
blocked-by: [058]
---

## Slice

An endpoint whose introspection is off shows "GraphQL: introspection disabled"
on its target row. One whose introspection request failed shows
"GraphQL: not tested (<reason>)", so a clean result is real and a failure never
reads as clean.

## User stories covered

- An operator can tell introspection disabled apart from not tested.

## Layers touched

- Schema: none new. Writes `introspection: 'disabled' | 'unavailable'` with
  `reason` into `scan_targets.graphql_endpoint` (from 058).
- Service (`src/services/graphql.ts`):
  - `disabled`: the endpoint was detected by `typename`, and the introspection
    query returned a GraphQL error with no `__schema`. Use no error-message
    signature lists.
  - `unavailable`: timeout, network error, 5xx, or the response size cap, after
    detection.
  - Introduce the closed `GraphqlReason` union, the full set used across the GraphQL
    issues: `timeout | network-error | server-error | blocked-by-guard |
    rate-limited | redirected | response-too-large | auth-required |
    off-by-operator`.
- Fetch seam: a 1 MB response body cap. Hitting it gives `unavailable`
  (`response-too-large`), with no partial-JSON parsing.
- Route / UI (`src/routes/dashboard.ts`):
  - A per-row GraphQL status line for every non-`enabled` status.
  - Reason wording is mapped in one place. An unknown reason string falls back to
    the raw value, escaped.

## Definition of done

- [ ] Failing test written first, confirmed red
- [ ] Implementation makes it green
- [ ] Fake-fetch tests: errors with no `__schema` give `disabled`; timeout, 5xx
      and an oversized body each give `unavailable` with the right reason
- [ ] Dashboard tests: each status line, and the unknown-reason fallback
- [ ] `test`, `typecheck`, `lint` all pass
- [ ] Visible at: scan a local GraphQL server with introspection off; the endpoint
      row reads "introspection disabled"

## Out of scope

- `unknown` / `auth-required` (060)
- Host-level `unavailable` (061)
- Retries and `Retry-After` waits
