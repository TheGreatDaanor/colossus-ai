---
id: 064
title: Record the GraphQL passive-probing ADR and glossary terms
status: open
type: afk
blocked-by: []
---

## Slice

A reader of `docs/adr/` and `CONTEXT.md` can find why passive mode may send
read-only POSTs and why GraphQL endpoint rows bypass the shared pipeline, before
the code lands.

Docs-only exception to vertical slicing: it records decisions, needs no code,
and runs in parallel with 058.

## User stories covered

- Supports every GraphQL story: it defines the terms those stories use.

## Layers touched

- `docs/adr/0003-graphql-owned-module-and-passive-probing.md`, covering:
  - Passive mode may send read-only GraphQL POSTs. The line between modes is
    risk (no attack payloads, no state-changing operations), not the HTTP verb.
    Only two fixed queries are sent, enforced structurally by having no API for
    arbitrary operations.
  - Endpoint rows skip passive and active checks: a deliberate exception to the
    roadmap rule that discovered targets go through the identical pipeline.
  - `graphql.ts` exclusively owns rows with `graphql_endpoint` set. Later
    GraphQL phases opt in deliberately.
  - Probes don't honor `robots.txt`, matching exposed-file probing (022).
- `CONTEXT.md`:
  - Redefine **passive**: "sends only requests a normal client would send: no
    attack payloads, no state-changing operations; may include read-only POSTs
    (GraphQL queries)". Link the ADR.
  - Add **GraphQL endpoint**, **GraphQL probe** and **introspection status**
    (enabled / disabled / unknown / unavailable; unknown and unavailable are never
    clean).

## Definition of done

- [ ] ADR written in the existing ADR format
- [ ] `CONTEXT.md` entries added
- [ ] `lint` passes
- [ ] Visible at: `docs/adr/0003-*.md`

## Out of scope

- `docs/MANUAL.md` (065)
