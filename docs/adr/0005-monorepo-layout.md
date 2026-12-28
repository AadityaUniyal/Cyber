# ADR 0005 · Single monorepo

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

There are several deployables (API, worker, web, CLI, sandbox image) that share models,
scoring code and rules, and change together during early development.

## Decision

Keep everything in one repository with `apps/`, `packages/`, `sandbox/`, `infra/`, `eval/`
and `docs/` (see [05-architecture.md](../05-architecture.md)). Python projects are managed
with `uv` workspaces; the web app uses `pnpm`.

## Alternatives considered

- **Repository per service:** cleaner ownership boundaries, but cross-cutting changes
  (e.g. a new finding field) would need coordinated releases across repos.

## Consequences

- One CI pipeline with path filters so web-only changes do not run Python tests.
- One place for docs, issues and milestones.
