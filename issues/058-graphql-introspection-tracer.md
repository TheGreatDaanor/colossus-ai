---
id: 058
title: Detect a GraphQL endpoint and report introspection enabled
status: open
type: afk
blocked-by: []
---

## Slice

Scanning a host that serves GraphQL with introspection enabled at a well-known
path shows a new target row "found by GraphQL probe from `<parent URL>`" carrying a
`graphql-introspection` finding with labeled evidence fields.

This is the thick first slice: fetch seam, new module, schema, scanner wiring and
report surface. Later GraphQL issues add to it.

## User stories covered

- An operator scanning a host gets an endpoint at `/graphql`, `/api/graphql`,
  `/v1/graphql` or `/api/v1/graphql` found without knowing where it lives.
- An operator gets a `graphql-introspection` finding when introspection is enabled.
- Introspection newly exposed is marked new; repeats are not (054 key, unchanged).
- One finding per endpoint URL, even when several hosts front one backend.
- Passive mode never sends a state-changing GraphQL operation.

## Layers touched

- Fetch seam (`src/services/active-scanner.ts`): widen `BodyFetchImpl` /
  `guardedFetchText` in place to take `{ method, body, headers }`. Existing callers
  are unchanged. The SSRF guard, the shared 10s timeout and the redirect rules apply
  to POST. A POST is never re-sent across a redirect: a redirect means "not GraphQL"
  for that path.
- Schema (`src/db/schema.ts`, migration via `drizzle-kit generate`, never by hand):
  - `scan_targets.graphql_endpoint`: text (JSON), nullable:
    `{ introspection: 'enabled' | 'disabled' | 'unknown' | 'unavailable', reason?: GraphqlReason, detectedBy: 'typename' | 'error-shape' }`.
    This slice only writes `enabled` / `typename`.
  - `scan_targets.discovered_via`: text, nullable, `'crawl' | 'graphql-probe'`.
    Null on existing rows reads as crawl. The first registration wins.
  - New `structured_evidence` kind:
    `{ kind: 'graphql-introspection', url, queryType: string, typeCount: number, mutationsExposed: boolean }`.
    `evidenceSnippet` and `evidencePath` stay null.
- Service: new deep module `src/services/graphql.ts`.
  - Public interface: `probeHost(origin, { fetch, submittedPath?, register })`,
    returning the probe result plus an optional endpoint `{ row, result, finding? }`.
  - The two queries are private module constants. There is no function that sends a
    caller-supplied operation.
  - Probe: POST to the four paths in order, sequentially, stopping at the first hit.
    Headers: `Content-Type: application/json`, `Accept: application/json`, the
    scan's configured User-Agent. Body: `{"query":"{__typename}"}`. No
    `operationName`, no `variables`, no cookies or auth headers, no GET fallback.
  - Detection: `data.__typename` is a string. No response Content-Type is required.
  - Introspection query: `{__schema{queryType{name} mutationType{name} types{name}}}`.
    Enabled means `data.__schema.queryType.name` is a string. Store counts only,
    never type names or schema content.
  - Finding: category `graphql-introspection`, severity `low`, confidence
    `definitive`, regardless of `mutationsExposed`. LLM enrichment runs unchanged.
- Scanner (`src/services/scanner.ts`):
  - Call `probeHost` once per host (scheme, host and port) on its root target,
    inside the existing per-target concurrency, before that host's crawl.
  - Eligible hosts are exactly the scan's target hosts. Probing never introduces a
    host.
  - Register the endpoint through the scan's `seenUrls` / `sameTargetKey`
    insert-or-get, with no `await` between the check and the add. Set
    `discovered_from` to the root target and `discovered_via: 'graphql-probe'`.
  - Endpoint rows sit outside the 25-page discovery cap, add no crawl depth and are
    never crawled.
  - Rows with `graphql_endpoint` set skip all passive checks and all active checks
    (injection classes, SSRF, access control).
  - Runs in passive and active mode. `robots.txt` is not honored (matching 022).
    Every scan re-probes; nothing is cached across scans.
- Route / UI (`src/routes/dashboard.ts`):
  - The endpoint target row shows the provenance label.
  - The finding's evidence renders as labeled fields (endpoint, query type, type
    count, mutations exposed). Malformed evidence falls back to escaped raw JSON,
    like 056.

## Definition of done

- [ ] Failing test written first, confirmed red
- [ ] Implementation makes it green
- [ ] Fake-fetch tests in `graphql.ts`: typename hit on each path, stop at first
      hit, introspection enabled with counts and the mutations flag
- [ ] A test asserts every request body sent is exactly one of the two query constants
- [ ] Fetch-seam tests: POST honored through the guard; a redirect is never re-POSTed
- [ ] Scanner end-to-end: endpoint row with provenance, finding, passive and
      active checks skipped on the endpoint row, no extra crawl depth
- [ ] Dashboard test: labeled evidence fields and the provenance label
- [ ] `test`, `typecheck`, `lint` all pass
- [ ] Visible at: `npm run dev`, scan a local GraphQL server with introspection on,
      open the scan report

## Out of scope

- Disabled, unavailable and size-cap statuses (059)
- Error-shaped detection, the control request and `unknown` (060)
- Per-host probe status, the scan summary and the log line (061)
- The opt-out (062)
- Submitted non-root URLs and reuse of an existing row found by crawl or
  submission (063)
- GraphQL injection, GraphQL access control, authenticated introspection, IDE pages,
  JS-bundle discovery, DoS-shaped checks, schema storage
