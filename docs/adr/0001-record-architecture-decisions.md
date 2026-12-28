# ADR 0001 · Record architecture decisions

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

Design choices in this project (languages, queueing, sandboxing) have trade-offs that
should be visible later, in reviews and in the final report.

## Decision

Record each significant decision as a short Architecture Decision Record in `docs/adr/`,
numbered sequentially, using the format: Context, Decision, Alternatives considered,
Consequences. A superseded ADR is not deleted; its status changes to
"Superseded by ADR-XXXX".

## Consequences

- Decisions and their reasons are reviewable.
- Small overhead per decision; only decisions that are expensive to reverse need an ADR.
