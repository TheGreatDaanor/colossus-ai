---
id: 062
title: Let operators turn GraphQL probing off per program or per scan
status: open
type: afk
blocked-by: [061]
---

## Slice

An operator turns GraphQL probing off for a program, or for one scan submission.
The scan then sends no probe requests and its report reads
"GraphQL probing: off (operator)".

## User stories covered

- An operator can turn probing off for a program, and scheduled and program scans
  respect it.
- An operator can override the setting on a single scan submission.

## Layers touched

- Schema (migration generated): `programs.graphql_probing`, integer (boolean),
  nullable. Null means the default (on).
- Service:
  - `src/services/programs.ts` stores the program setting.
  - `src/services/scanner.ts` resolves per-scan override, then the program
    setting, then on, and writes the resolved value to `scans.graphql_probing`
    (from 061). Scheduled enumeration (040) and program scans (037) inherit the
    program value.
- Route / UI:
  - `src/routes/scans.ts` accepts a per-scan `graphqlProbing` override.
  - `src/routes/programs.ts` accepts the program setting.
  - The dashboard summary shows "off (operator)" (reason `off-by-operator`).

## Definition of done

- [ ] Failing test written first, confirmed red
- [ ] Implementation makes it green
- [ ] Tests: resolution order; a program set to false means no probe requests in
      a scheduled scan; the per-scan override wins; the stored value is shown in
      the summary
- [ ] `test`, `typecheck`, `lint` all pass
- [ ] Visible at: submit a scan with `graphqlProbing: false` and read the summary

## Out of scope

- A configurable probe path list
- Global environment-variable switches
