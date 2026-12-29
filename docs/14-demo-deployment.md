# 14 · Demo Deployment (Render, free plans)

[`render.yaml`](../render.yaml) deploys a public demo on Render's free plans, at no cost.
It is a demonstration, not a production deployment.

**Live:** dashboard <https://packsentinel-web-60vm.onrender.com>, API
<https://packsentinel-api-60vm.onrender.com> (`/healthz`, `/readyz`; other routes need a
key). Deployed 2026-12-29 from commit `6f0f268`. The free database expires around
2027-01-28 unless upgraded.

Checked after the first deploy: `/readyz` reported Postgres and Key Value ready, an
anonymous API request got 401, and analyzing `left-pad@1.3.0` from the dashboard went
from download to verdict (allow, score 0) within seconds.

## What runs

| Resource | Render type | Role |
|----------|-------------|------|
| `packsentinel-api` | Free web service (Docker) | Migrations on start, then the API plus one Celery worker with an embedded beat scheduler ([`infra/render/start-api.sh`](../infra/render/start-api.sh)) |
| `packsentinel-web` | Free web service (Docker) | The dashboard (installable PWA) |
| `packsentinel-db` | Free Postgres | All relational data |
| `packsentinel-kv` | Free Key Value | Celery broker and rate-limit counters |

The API and the worker share one container because Render has no free background
workers. Tarballs are kept in the container's temporary directory
(`PACKSENTINEL_ARTIFACT_STORE=filesystem`). Losing them on a restart costs a re-download:
each tarball is verified against the registry hash again.

## How the dashboard gets its key

An environment group holds one generated secret, `PACKSENTINEL_DEMO_KEY_SEED`, which both
services receive. On start, the API registers the key derived from it
(`packsentinel-admin ensure-key`, idempotent) for an organization named `demo`, with
`package:read`, `scan:read` and `scan:write`. The dashboard derives the same key
(`apps/web/src/lib/api-key.ts`). A shared test vector keeps the Python and TypeScript
derivations identical. Nobody copies a key, and no key is in the repository.

The dashboard calls the API over its public HTTPS hostname, because free web services
cannot receive private-network traffic.

## Differences from a real deployment

| Topic | Demo | Real deployment |
|-------|------|-----------------|
| Sandbox (T1, T2) | Not deployed. Analyses use static, diff and metadata signals only | Dedicated Linux host with gVisor |
| Access | Anyone can analyze any npm version through the dashboard; one shared key limited to 60 requests a minute | Per-team keys, dashboard login |
| Availability | Services sleep after 15 idle minutes and take about a minute to wake; the OSV check runs only while awake | Always-on workers |
| Data | Free Postgres expires 30 days after creation (then 14 days to upgrade before deletion) | Paid Postgres with backups |
| Artifacts | Temporary directory | Object storage |

Authentication is still required (`PACKSENTINEL_AUTH_REQUIRED=true`) and production checks
still run: the API refuses to start with development credentials.

## Deploying and updating

1. The Blueprint is created from this repository's `main` branch with auto-sync off, so
   later pushes do not change infrastructure without a reviewed plan.
2. Services redeploy on pushes to `main` that touch their files, once CI passes
   (`autoDeployTrigger: checksPass`, `buildFilter`).
3. To retire the demo, delete the Blueprint's resources in the Render Dashboard.

Render's free-plan limits are described in [Render's documentation](https://render.com/docs/free).
