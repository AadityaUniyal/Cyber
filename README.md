# PackSentinel

**Catch malicious npm packages before they are installed.**

`npm audit`, Dependabot and OSV-Scanner warn you about packages that someone has
*already reported*. Attackers win in the hours or days before that report exists: a
hijacked maintainer account pushes a new version, or a typosquatted package lands in a
lockfile. PackSentinel analyzes each package version **before** it reaches a laptop or CI
runner and returns `allow`, `warn` or `block`, with the evidence behind the verdict.

[![CI](https://github.com/AadityaUniyal/Cyber/actions/workflows/ci.yml/badge.svg)](https://github.com/AadityaUniyal/Cyber/actions/workflows/ci.yml)
[![Security](https://github.com/AadityaUniyal/Cyber/actions/workflows/security.yml/badge.svg)](https://github.com/AadityaUniyal/Cyber/actions/workflows/security.yml)

> **Status:** M7 (dynamic sandbox) complete. `packsentinel scan` checks every package a
> `package-lock.json` installs, and a GitHub Action posts the result on the pull
> request and fails the check on block. The [demo](examples/demo-gate/) shows a hijacked
> release being blocked. The dashboard at http://localhost:3000 explains each verdict.
> The dynamic sandbox (M7) installs risky packages in an isolated container seeded with
> fake credentials and flags any that send them out.

## How it works

```mermaid
flowchart LR
  L[Lockfile in CI] --> API[PackSentinel API]
  API -->|cached| V[Verdict + evidence]
  API -->|new version| P[Analysis pipeline]
  P --> S[Static rules]
  P --> M[Registry metadata]
  P --> D[Diff vs previous version]
  P --> X[Sandbox install<br/>with honeytokens]
  S & M & D & X --> SC[Explainable score]
  SC --> V
  V --> G{CI gate}
```

- **Static analysis:** install scripts, obfuscation, credential-file access, environment
  harvesting, exfiltration channels.
- **Metadata:** package age, maintainer changes, typosquatting, provenance.
- **Version diff:** flags capabilities a version gained compared with the previous one,
  the clearest sign of an account takeover.
- **Sandbox:** installs the package under gVisor with fake credentials and records
  network, file and process activity.
- **CI gate and dashboard:** lockfile scanning, per-project policy, overrides with an
  audit trail.

## Quickstart (local development)

Requirements: Docker Desktop, [uv](https://docs.astral.sh/uv/), Node.js 22+ (with corepack).

```bash
docker compose up -d --build      # postgres, redis, S3 storage, api, worker, web
curl http://localhost:8000/readyz # {"status":"ready",...}
open http://localhost:3000        # dashboard: look up e.g. esbuild@0.24.0

uv run packsentinel analyze npm:left-pad@1.3.0   # same analysis from the terminal; exit code = verdict
uv run packsentinel scan path/to/package-lock.json  # gate a whole lockfile: 0 pass, 2 block, 3 error
```

Gate pull requests with the GitHub Action (the API must be reachable from the runner):

```yaml
- uses: AadityaUniyal/Cyber/action@main
  with:
    api-url: https://packsentinel.example.internal
    policy: .github/packsentinel-policy.json   # optional: thresholds, cooldown, allow/deny
    api-key: ${{ secrets.PACKSENTINEL_API_KEY }} # a scan:write + scan:read key
```

API keys (the local stack accepts requests without one; production requires them):

```bash
docker compose exec api packsentinel-admin create-org acme
docker compose exec api packsentinel-admin create-key --org acme --name ci --scopes scan:write,scan:read --expires-days 90
export PACKSENTINEL_API_KEY=...   # shown once; the CLI and the dashboard read it from the environment
```

Set `PACKSENTINEL_AUTH_REQUIRED=true` to reject requests without a key. Keys are rate
limited (600 requests a minute by default), and an hourly OSV check flags versions later
reported as malware: see `GET /api/v1/alerts` and [the security verification](docs/13-security-verification.md).

Run the checks that CI runs:

```bash
uv sync
uv run ruff check . && uv run ruff format --check . && uv run mypy packages apps eval
uv run pytest --cov
cd apps/web && corepack pnpm install && corepack pnpm lint && corepack pnpm typecheck && corepack pnpm test
```

| Path | What lives there |
|------|------------------|
| `packages/core` | Shared settings, domain types, DB models and Alembic migrations |
| `packages/rules` | Detection engine: static, metadata and diff rules, scoring, fixtures |
| `apps/api` | FastAPI service (health probes, package lookup/analyze, lockfile scans, rule catalog) |
| `apps/worker` | Celery workers: npm client, safe extractor, artifact store, ingestion, analysis |
| `apps/cli` | `packsentinel` CLI: `analyze` one version, `scan` a lockfile (text, JSON, PR comment) |
| `action/` | Composite GitHub Action: scan, job summary, PR comment, fail on block |
| `examples/demo-gate` | Harmless fixtures, a local registry and lockfiles for the CI gate demo |
| `apps/web` | Next.js dashboard: package lookup, report with breakdown/diff/findings, rule catalog |
| `infra/` | Dockerfiles and service config |

## Planned stack

FastAPI · Celery + Redis · PostgreSQL · SeaweedFS (S3) · Next.js · Docker + gVisor · Typer CLI ·
GitHub Actions

## Documentation

Start with [`docs/README.md`](docs/README.md): problem, related work, requirements,
architecture, workflows, detection engine, data model, API, threat model, evaluation
plan and roadmap, plus the [architecture decision records](docs/adr/).

## Roadmap

| Milestone | Focus |
|-----------|-------|
| M0 | Planning and design docs ✅ |
| M1 | Monorepo skeleton, Docker Compose, CI ✅ |
| M2 | npm ingestion and safe extraction ✅ |
| M3 | Static analysis rules ✅ |
| M4 | Metadata and diff analysis ✅ |
| M5 | Scoring and dashboard lookup ✅ |
| M6 | CLI, scans API, GitHub Action ✅ |
| M7 | Dynamic sandbox ✅ |
| M8 | Evaluation report 🟡 false positives measured ([report](eval/REPORT.md)); malware recall needs the isolated host |
| M9 | Hardening 🟡 API keys, scopes, audit log, rate limits, OSV malware alerts, CSP ([verification](docs/13-security-verification.md)); v1.0.0 tag pending |

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
