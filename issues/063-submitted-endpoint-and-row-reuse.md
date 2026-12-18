---
id: 063
title: Test submitted non-root URLs as GraphQL and reuse existing target rows
status: open
type: afk
blocked-by: [058]
---

## Slice

An operator who submits `https://host/api/query` gets it evaluated as a GraphQL
endpoint on that same target row. An endpoint already present as a submitted or
crawled target is reused, not duplicated.

## User stories covered

- An operator can submit a specific non-root URL and have it tested as GraphQL.
- An operator doesn't get duplicate targets when the crawl or their submission
  already covers an endpoint URL.

## Layers touched

- Service (`src/services/graphql.ts`, `submittedPath`):
  - A submitted URL whose path is not `/` also gets the `{__typename}` oracle.
  - Bare `/` roots (including every program inventory root) never do: a POST to
    `/` risks triggering form handlers in passive mode.
- Scanner:
  - Registration through `seenUrls` / `sameTargetKey` is insert-or-get. An
    existing row gets `graphql_endpoint` set and keeps its own `discovered_via`
    (first registration wins).
  - Paths already covered by an existing row's result aren't fetched twice.
  - Once `graphql_endpoint` is set, a reused row also skips passive and active
    checks.
- Schema: none new.
- Route / UI: none new (existing row rendering).

## Definition of done

- [ ] Failing test written first, confirmed red
- [ ] Implementation makes it green
- [ ] Tests: a submitted `/api/query` is detected; a submitted `/` gets no root
      POST; an operator-submitted `/graphql` gives one row, not two; a crawled
      `/graphql` link plus a probe hit gives one row; injection classes don't
      fire on a reused GraphQL row
- [ ] `test`, `typecheck`, `lint` all pass
- [ ] Visible at: submit a non-root GraphQL URL; the report shows a single row
      with the GraphQL result

## Out of scope

- An operator-supplied endpoint field
- Per-program path lists
- A unique database index on (scan, normalized URL)
