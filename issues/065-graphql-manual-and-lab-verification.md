---
id: 065
title: Document GraphQL report lines and verify against a real lab
status: open
type: human
blocked-by: [059, 060, 061, 062, 063]
---

## Slice

An operator can read `docs/MANUAL.md` to understand every GraphQL report line,
and a human has seen each status on a real GraphQL server.

## User stories covered

- Real-server confirmation of every GraphQL story (the unit tests use fakes only).

<!-- human: needs judgement on whether the real report reads right, and running
throwaway Docker labs. -->

## Layers touched

- `docs/MANUAL.md`, a GraphQL section covering:
  - What is probed (four paths, plus submitted non-root URLs).
  - Each status line and reason.
  - The scan summary.
  - The opt-out (program and per scan).
  - Local lab steps.
- Lab, not committed:
  - A throwaway Docker container running a deliberately vulnerable GraphQL app
    with introspection on.
  - A second one with it off.
  - One behind a basic-auth reverse proxy.

## Definition of done

- [ ] Passive scan of the lab shows `enabled` (finding), `disabled` and
      `unknown (auth required)`
- [ ] The summary counts match
- [ ] An opted-out scan shows "off (operator)"
- [ ] MANUAL section written
- [ ] Visible at: `docs/MANUAL.md` GraphQL section

## Out of scope

- A committed docker-compose lab
- Tests against live bug bounty targets
