# PackSentinel

**Catch malicious npm packages before they are installed.**

`npm audit`, Dependabot and OSV-Scanner warn you about packages that someone has
*already reported*. Attackers win in the hours or days before that report exists: a
hijacked maintainer account pushes a new version, or a typosquatted package lands in a
lockfile. PackSentinel analyzes each package version **before** it reaches a laptop or CI
runner and returns `allow`, `warn` or `block`, with the evidence behind the verdict.

[![CI](https://github.com/AadityaUniyal/Cyber/actions/workflows/ci.yml/badge.svg)](https://github.com/AadityaUniyal/Cyber/actions/workflows/ci.yml)
[![Security](https://github.com/AadityaUniyal/Cyber/actions/workflows/security.yml/badge.svg)](https://github.com/AadityaUniyal/Cyber/actions/workflows/security.yml)

> **Status: v1.1.0.** `packsentinel scan` checks every package a `package-lock.json`
> or `pnpm-lock.yaml` installs; the GitHub Action posts the result on the pull request and fails the check on
> block. The dashboard explains each verdict, tracks scans and alerts, and installs as an
> app. Measured on 500 popular releases: 0.4% flagged at warn, none blocked; GuardDog's
> threat rules flagged 3.6% of the same releases ([evaluation](eval/REPORT.md)). Recall on real malware is not measured yet.
>
> **Live demo:** [packsentinel-web-60vm.onrender.com](https://packsentinel-web-60vm.onrender.com)
> (free plan: the first request after a quiet spell takes about a minute; no sandbox;
> see [demo deployment](docs/14-demo-deployment.md)).

<p align="center">
  <img src="docs/images/package-report.jpg" alt="PackSentinel report for esbuild 0.24.0: risk score 33 of 100, verdict allow, with a per-rule score breakdown and the changes since 0.23.1" width="820">
</p>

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
- **Security engine:** findings mapped to MITRE ATT&CK as a kill chain, the dependency
  blast radius of each flagged package, Sigstore verification of npm provenance, a
  hash-chained audit log anchored daily in Sigstore's public Rekor log, CycloneDX SBOM
  export, and signed verdicts (DSSE, in-toto, SLSA Verification Summary) that
  `packsentinel verify` checks offline ([details](docs/15-security-engine.md)).
- **Proof, not claims:** every threat in the [threat model](docs/10-threat-model.md)
  links to the tests that prove its control ([verification](docs/13-security-verification.md)),
  and CI fails if a cited test disappears.

## Architecture

```mermaid
flowchart TB
  subgraph Clients
    CLI[packsentinel CLI]
    GHA[GitHub Action]
    UI[Dashboard PWA<br/>Next.js]
  end
  CLI & GHA -->|Bearer API key| API
  UI -->|server-side, own key| API
  API[FastAPI<br/>auth, scopes, rate limits, audit log] --> PG[(PostgreSQL)]
  API -->|enqueue| R[(Redis)]
  R --> W[Celery workers<br/>fetch, analyze]
  W -->|verified tarballs| S3[(S3 storage)]
  W --> PG
  W -->|risky versions| SB[Sandbox worker<br/>gVisor, honeytokens, sinkhole]
  B[Celery beat] -->|hourly| OSV[OSV API<br/>MAL- advisories]
  B --> R
  W -->|npm registry, allow-listed hosts| NPM[(registry.npmjs.org)]
```

Design details: [architecture](docs/05-architecture.md), [detection engine](docs/07-detection-engine.md),
[API](docs/09-api-design.md), [threat model](docs/10-threat-model.md) and
[security verification](docs/13-security-verification.md).

## Screenshots

| Lookup and recent analyses | Scan report |
|---|---|
| ![Dashboard home with a package lookup form and the recently analyzed versions](docs/images/dashboard-home.jpg) | ![A local demo scan of four packages, all allowed, with counts per verdict](docs/images/scan-report.jpg) |

## Quickstart (local development)

Requirements: Docker Desktop, [uv](https://docs.astral.sh/uv/), Node.js 22+ (with corepack).

```bash
docker compose up -d --build      # postgres, redis, S3 storage, api, worker, web
curl http://localhost:8000/readyz # {"status":"ready",...}
open http://localhost:3000        # dashboard: look up e.g. esbuild@0.24.0

uv run packsentinel analyze npm:left-pad@1.3.0   # same analysis from the terminal; exit code = verdict
uv run packsentinel scan path/to/package-lock.json  # or pnpm-lock.yaml; gate a whole lockfile: 0 pass, 2 block, 3 error
```

**Install the dashboard as an app.** Open the dashboard in Chrome, Edge or Safari and
choose *Install PackSentinel* (address bar) or *Add to Home Screen* (mobile). It opens in
its own window with shortcuts to Lookup, Alerts and Rules. Browsers only offer this on
`localhost` or over HTTPS. Offline, it shows a notice instead of old verdicts.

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

## Stack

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
| M9 | Hardening ✅ API keys, scopes, audit log, rate limits, OSV malware alerts, CSP ([verification](docs/13-security-verification.md)); tagged v1.0.0 |
| M10 | Security engine ✅ ATT&CK kill chain, blast radius, audit hash chain, SBOM, Sigstore provenance verification ([details](docs/15-security-engine.md)) |

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
