# ADR 0002 · Python with FastAPI for the API and analyzers

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

The backend has two jobs: a typical REST API, and analysis code that parses archives,
runs Semgrep/YARA and computes scores. Sharing models and scoring code between the API,
workers and CLI avoids duplication.

## Decision

Use Python 3.12+ for the API (FastAPI, Pydantic v2, SQLAlchemy 2, Alembic), the workers
and the CLI (Typer). Shared code lives in `packages/core`.

## Alternatives considered

- **Node.js / TypeScript backend:** one language with the frontend, and native JS parsing
  for npm packages. But the security tooling ecosystem (yara-python, Semgrep integration,
  data analysis for evaluation) is stronger in Python.
- **Go:** fast and easy to ship as a single binary (nice for the CLI), but slower to build
  the analysis and evaluation code in, and less familiar for the team.

## Consequences

- The frontend is TypeScript and the backend Python: two toolchains in CI.
- JavaScript code is analyzed with language-agnostic tools (Semgrep, YARA, tree-sitter)
  rather than a JS runtime.
- FastAPI generates the OpenAPI schema, which can generate a typed client for the web app.
