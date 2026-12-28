# 05 · System Architecture

## Overview

PackSentinel is a set of small services around one idea: **analyze each package version
once, store the verdict, and serve it to every project that asks.**

```mermaid
flowchart LR
  subgraph Clients
    CLI[CLI / GitHub Action]
    WEB[Web dashboard<br/>Next.js]
  end

  subgraph Control plane
    API[API service<br/>FastAPI]
    PG[(PostgreSQL)]
    REDIS[(Redis<br/>queue + cache)]
    S3[(Object storage<br/>SeaweedFS / S3)]
  end

  subgraph Analysis plane
    ORCH[Orchestrator worker]
    FETCH[Fetcher]
    STATIC[Static analyzer]
    META[Metadata analyzer]
    DIFF[Diff analyzer]
    SCORE[Scorer]
  end

  subgraph Isolated sandbox host
    DYN[Dynamic analyzer<br/>Docker + gVisor]
  end

  REG[(npm registry)]
  OSV[(OSV.dev MAL- feed)]

  CLI -->|HTTPS + API key| API
  WEB -->|HTTPS + session| API
  API <--> PG
  API -->|enqueue| REDIS
  REDIS --> ORCH
  ORCH --> FETCH --> REG
  FETCH --> S3
  ORCH --> STATIC & META & DIFF
  ORCH -->|only by policy| DYN
  STATIC & META & DIFF & DYN --> SCORE
  SCORE --> PG
  OSV -->|scheduled sync| ORCH
```

## Components

| Component | Responsibility | Tech |
|-----------|----------------|------|
| **Web dashboard** | Package lookup, scan history, findings with evidence, policy editor, overrides | Next.js (App Router), TypeScript, Tailwind |
| **CLI** | Parse lockfiles, call the scan API, apply exit codes, print a report | Python, Typer |
| **GitHub Action** | Thin wrapper over the CLI, posts a PR comment | Composite action |
| **API service** | Auth, orgs/projects, scans, verdict lookup, policy, webhooks. Stateless | FastAPI, SQLAlchemy, Pydantic |
| **Orchestrator** | Turns "analyze `pkg@ver`" into a pipeline of jobs, handles retries and dedup | Celery worker |
| **Fetcher** | Downloads metadata + tarball, verifies SHA-512, stores in object storage | httpx |
| **Static analyzer** | Safe unpack, rule engine (Semgrep, YARA, Python checks) | Celery worker |
| **Metadata analyzer** | Age, maintainers, typosquatting, repository, provenance | Celery worker |
| **Diff analyzer** | Capability delta against the previous version | Celery worker |
| **Dynamic analyzer** | Installs and imports the package in a sandbox, records behavior | Docker + gVisor, strace, DNS sinkhole |
| **Scorer** | Combines signals into score, verdict and evidence | Pure Python module |
| **PostgreSQL** | System of record | PostgreSQL 17 |
| **Redis** | Job broker, short-lived verdict cache, rate limiting | Redis 7 |
| **Object storage** | Package artifacts and sandbox traces, content-addressed | SeaweedFS locally (ADR 0007), any S3-compatible store in deployment |

## Key design decisions

1. **Analyze once, share everywhere.** The cache key is `(ecosystem, name, version,
   integrity_hash, analyzer_version)`. A package that ten projects use is analyzed once.
   Keying by hash also stops cache poisoning if a registry ever served different bytes.
2. **Control plane and analysis plane are separated.** The API never touches package
   contents. Workers that open untrusted archives have no database credentials beyond what
   they need, and the dynamic sandbox runs on a **separate host** with no access to the
   internal network. See [10-threat-model.md](10-threat-model.md).
3. **Asynchronous by default.** Analysis can take a minute; the API answers with what it
   knows now and a scan ID to poll. CI waits with a timeout.
4. **Dynamic analysis is expensive, so it is policy-driven.** It runs when there is an
   install script, when static or diff findings cross a threshold, or when the project asks
   for it. This keeps cost and latency down.
5. **Rules are data.** Detection rules are versioned files (Semgrep YAML, YARA, JSON lists)
   with tests, so adding a rule never needs a code change in the engine.
6. **Explainable scoring first, ML later.** Start with weighted rules that a human can
   audit; only consider a learned model once there is a labeled dataset and a baseline to beat.

## Repository layout (planned monorepo)

```text
apps/
  api/          FastAPI service
  worker/       Celery app: orchestrator, fetcher, analyzers, scorer
  web/          Next.js dashboard
  cli/          Typer CLI (also used by the GitHub Action)
packages/
  core/         Shared Python models, scoring, policy evaluation
  rules/        Semgrep / YARA rules, popular-package lists, rule tests
sandbox/
  npm/          Sandbox image + entrypoint for npm installs
infra/
  docker-compose.yml, deployment notes
eval/
  Dataset loaders, evaluation harness, reports
docs/
```

## Deployment views

**Local development:** `docker compose up` runs API, worker, web, Postgres, Redis and SeaweedFS (S3).
Dynamic analysis is off by default. `compose.sandbox.yaml` adds a sandbox worker in a weak
local profile (runc, Docker socket mounted) that is **not safe for real malware** and is
allowed only for the `@packsentinel-demo` fixtures.

**Demo deployment:** one VM for the control plane plus a second, isolated Linux VM for
the sandbox worker (gVisor `runsc`, egress only to a DNS sinkhole / logging proxy). The two
communicate only through the Redis queue and object storage, with separate credentials.
