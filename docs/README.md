# Design Docs

Read in order; each builds on the previous one.

| # | Document | Answers |
|---|----------|---------|
| 01 | [Problem statement](01-problem-statement.md) | What problem, why now, what is in scope |
| 02 | [Related work](02-related-work.md) | What exists, where the gap is, what we contribute |
| 03 | [Users and stories](03-users-and-stories.md) | Who uses it and for what |
| 04 | [Requirements](04-requirements.md) | Functional and non-functional requirements |
| 05 | [Architecture](05-architecture.md) | Components, data flow, deployment |
| 06 | [Workflows](06-workflows.md) | CI scan, analysis pipeline, overrides, alerts |
| 07 | [Detection engine](07-detection-engine.md) | Signals, rules, scoring, limitations |
| 08 | [Data model](08-data-model.md) | Tables and relationships |
| 09 | [API design](09-api-design.md) | Endpoints, auth, conventions |
| 10 | [Threat model](10-threat-model.md) | How PackSentinel itself could be attacked |
| 11 | [Evaluation plan](11-evaluation-plan.md) | How we measure whether it works |
| 12 | [Roadmap](12-roadmap.md) | Milestones and risks |
| 13 | [Security verification](13-security-verification.md) | Threat model checked against the code (M9) |
| 14 | [Demo deployment](14-demo-deployment.md) | Free Render demo: what runs and how it differs |
| 15 | [Security engine features](15-security-engine.md) | ATT&CK mapping, blast radius, audit hash chain, SBOM, Sigstore provenance (M10) |

## Architecture Decision Records

| ADR | Decision |
|-----|----------|
| [0001](adr/0001-record-architecture-decisions.md) | Record decisions as ADRs |
| [0002](adr/0002-python-fastapi-backend.md) | Python + FastAPI backend |
| [0003](adr/0003-celery-redis-job-queue.md) | Celery + Redis for background jobs |
| [0004](adr/0004-sandbox-docker-gvisor.md) | Docker + gVisor sandbox on a separate host |
| [0005](adr/0005-monorepo-layout.md) | Single monorepo |
| [0006](adr/0006-npm-first.md) | npm first, PyPI later |
| [0007](adr/0007-seaweedfs-object-storage.md) | SeaweedFS instead of MinIO for object storage |
| [0008](adr/0008-builtin-rule-engine.md) | Built-in rule engine for static analysis; Semgrep deferred |
