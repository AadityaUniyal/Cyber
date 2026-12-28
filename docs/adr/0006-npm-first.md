# ADR 0006 · Support npm first, PyPI later

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

Supporting two ecosystems doubles the work in fetching, unpacking, rules and sandbox
images. The timeline is about 12 weeks.

## Decision

Build the full pipeline end to end for npm only. Design interfaces (`Ecosystem` adapter
for fetching, lockfile parsing and sandbox commands) so PyPI can be added later without
changing the core.

## Alternatives considered

- **Both ecosystems from the start:** broader coverage, but a high risk of finishing two
  half-working pipelines instead of one complete, evaluated one.
- **PyPI first:** Python packages are easy to analyze in Python, but npm install scripts
  and the size of the npm ecosystem make it the more common target in recent incidents.

## Consequences

- The evaluation covers npm only; the report must say so.
- An `Ecosystem` abstraction exists from M2, with one implementation.
