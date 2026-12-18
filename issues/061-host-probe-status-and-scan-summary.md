---
id: 061
title: Record per-host probe status and show a scan-level GraphQL summary
status: open
type: afk
blocked-by: [058]
---

## Slice

Every new scan report shows "GraphQL: probed N hosts, found M endpoints, K hosts
not tested (reasons)". Old scans show no GraphQL summary at all, so silence is
never ambiguous.

## User stories covered

- An operator can see on every new scan whether GraphQL probing ran and what it
  found.
- An operator reading a pre-feature scan sees no GraphQL summary.
- Rate-limited, redirected and blocked hosts read as not tested, never as
  no-endpoint.
- A maintainer can see per-scan GraphQL activity in the logs.

## Layers touched

- Schema (migration generated, never by hand):
  - `scan_targets.graphql_probe`: text (JSON), nullable:
    `{ status: 'found' | 'no-endpoint' | 'unavailable', reason?: GraphqlReason }`,
    set on the host's root target.
  - `scans.graphql_probing`: integer (boolean), nullable, **with no database
    default**. New scans always write true in this issue. Null means the scan
    predates the feature. A `DEFAULT true` would wrongly mark old scans as probed.
- Service (`src/services/graphql.ts`):
  - `unavailable` only when every path ended in a network error, timeout or 5xx.
    A single 404 or HTML response makes the host `no-endpoint`.
  - A 429 on any path stops probing that host: `unavailable` (`rate-limited`).
  - Every path redirected: `unavailable` (`redirected`).
  - Blocked by the SSRF guard: `unavailable` (`blocked-by-guard`).
  - No retries.
- Scanner: write `graphql_probe`. Emit one per-scan log line: hosts probed,
  requests sent, endpoints found by `detectedBy`, introspection counts per status,
  hosts unavailable.
- Route / UI (`src/routes/dashboard.ts`):
  - The scan summary is derived at read time from `graphql_probe` and
    `graphql_endpoint`, with not-tested hosts grouped by reason.
  - It stays separate from the 056 SSRF summary.
  - It is omitted when `scans.graphql_probing` is null.

## Definition of done

- [ ] Failing test written first, confirmed red
- [ ] Implementation makes it green
- [ ] Fake-fetch tests: all-timeout gives unavailable; a single 404 gives
      no-endpoint; a 429 stops early; all-redirect gives `redirected`
- [ ] Scanner tests: `graphql_probe` written, log line contents, a pre-existing
      scan stays null
- [ ] Dashboard tests: summary counts and reasons; no summary for a null scan
- [ ] `test`, `typecheck`, `lint` all pass
- [ ] Visible at: scan two hosts (one GraphQL, one not) and read the summary;
      open an old scan and see no GraphQL summary

## Out of scope

- The opt-out and "off (operator)" (062)
- A per-scan probe request budget
- Caching across scans
- A metrics store
- A GraphQL marker in the program inventory
- Merging with the SSRF summary
