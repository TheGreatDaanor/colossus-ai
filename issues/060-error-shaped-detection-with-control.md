---
id: 060
title: Detect auth-gated endpoints by error shape, confirmed against a control
status: open
type: afk
blocked-by: [058]
---

## Slice

A GraphQL endpoint that refuses anonymous queries appears as a target row reading
"GraphQL: introspection not tested (auth required)". A host that answers every
path with the same JSON error (an auth wall or REST error envelope) shows no
GraphQL endpoint at all.

## User stories covered

- An operator sees auth-gated GraphQL endpoints as not tested, never as clean.
- An operator is not shown a fake endpoint on hosts that answer every path with
  the same JSON error.

## Layers touched

- Service (`src/services/graphql.ts`):
  - Weak signal: a JSON body with `errors[].message`, a `Content-Type` of
    `application/json` or `application/graphql-response+json`, and status 200,
    400, 401 or 403. A 404, 405 or 5xx is never detection.
  - Control: on the first weak signal for a host, POST the same `{__typename}` body
    to `/colossus-<random>` on that host, at most once per host with the result
    reused. If the control returns the same status and an error-shaped body,
    discard the weak signal. Otherwise record the endpoint with
    `detectedBy: 'error-shape'`.
  - An endpoint detected by `error-shape` gets `introspection: 'unknown'`, reason
    `auth-required`, whatever the introspection query returns. Never retry with
    operator identities.
  - Worst case per host: 4 path probes + 1 control.
- Schema: none new (uses `graphql_endpoint` from 058).
- Route / UI: the `auth-required` status line. If 059 hasn't landed yet, add the
  wording to the reason map that 059 introduces, or create it.

## Definition of done

- [ ] Failing test written first, confirmed red
- [ ] Implementation makes it green
- [ ] Fake-fetch tests: 401 JSON errors with a differing control give `unknown`;
      a matching control gives no endpoint; 404 JSON errors and wrong content
      types are not detection; the control is sent at most once per host
- [ ] The test asserting that every request body is one of the two constants
      still passes (the control reuses the `{__typename}` body)
- [ ] `test`, `typecheck`, `lint` all pass
- [ ] Visible at: scan a local GraphQL server behind basic auth; the endpoint row
      reads "not tested (auth required)"

## Out of scope

- Authenticated introspection using ADR 0002 identities
- Error-message signature lists
