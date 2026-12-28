# ADR 0003 · Celery with Redis for background analysis

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

Analysis takes seconds to minutes and must not block API requests. The pipeline has
parallel steps (static, metadata, diff) followed by a join (scoring), and needs retries,
time limits and separate worker pools (normal workers vs. sandbox workers on another host).

## Decision

Use Celery with Redis as the broker. Use chords for fan-out/fan-in, per-task time limits,
`acks_late` with idempotent tasks, and separate queues: `fetch`, `analyze`, `dynamic`.
The sandbox host consumes only the `dynamic` queue.

## Alternatives considered

- **RQ / arq:** simpler, but no built-in chords; we would write the join logic ourselves.
- **Durable workflow engines (Temporal etc.):** excellent guarantees, but heavy to run and
  learn for this scope.
- **Postgres-based queue:** fewer moving parts, but weaker tooling for routing work to a
  separate host.

## Consequences

- Redis becomes a required service (also used for caching and rate limits).
- Tasks must be idempotent because Celery may deliver a task more than once.
- Monitoring through Flower during development.
