# 09 · API Design

REST over HTTPS, JSON bodies, versioned under `/api/v1`. The OpenAPI schema is generated
by FastAPI and is the source of truth once code exists; this page is the design contract.

## Authentication

| Client | Method |
|--------|--------|
| CLI / CI | `Authorization: Bearer psk_<random>`, an org API key with scopes |
| Dashboard | Session cookie (`HttpOnly`, `Secure`, `SameSite=Lax`) after login, CSRF token on writes |

Scopes: `package:read`, `scan:write`, `scan:read`, `policy:write`, `admin`.

> **As built (M9):** API keys only; there is no dashboard login yet, so there are no
> passwords to brute-force. The dashboard is a server-side client that sends its own key
> (`PACKSENTINEL_API_KEY`); the browser never calls the API.
>
> - Keys are `psk_` + 40 base64url characters (240 bits). Only the SHA-256 hash and a
>   12-character display prefix are stored. Keys can expire and be revoked.
> - Implemented scopes: `package:read`, `scan:write`, `scan:read`, `admin`. Policy lives
>   in the repository and is sent with each scan, so `policy:write` is not needed yet.
> - Keys are managed with the `packsentinel-admin` console (`create-org`, `create-key`,
>   `list-keys`, `revoke-key`), which writes to the audit log. There is no key endpoint.
> - `PACKSENTINEL_AUTH_REQUIRED=false` (the local default) lets requests without a key in
>   as an anonymous principal. A key that is sent is still checked. Production refuses to
>   start with auth off.
> - Missing or bad key → `401` with `WWW-Authenticate: Bearer`; missing scope → `403`;
>   another organization's scan → `404`.
> - Writes (`package.analyze`, `scan.create`) and new advisories are recorded in an
>   append-only `audit_log`.
>
> **Rate limits.** A fixed one-minute window per key (per client IP for anonymous
> requests), default 600 (`PACKSENTINEL_RATE_LIMIT_PER_MINUTE`, `0` disables). Every
> response from a scoped endpoint carries `RateLimit-Limit`, `RateLimit-Remaining` and
> `RateLimit-Reset`; over the limit is `429` with `Retry-After`. The counter lives in
> Redis and fails open if Redis is down, so an outage cannot block CI.

## Endpoints

### Packages
| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/packages/{eco}/{name}/{version}` | `package:read` | Ingest status plus the analysis made by the current ruleset: score, verdict, findings, per-rule score `breakdown`, the before/after `diff` summary (`null` until it exists) and the sandbox `dynamic_status`, `dynamic_runtime` and `dynamic_detail` |
| POST | `/packages/{eco}/{name}/{version}/analyze` | `scan:write` (M9; it queues work) | Request analysis; `202` when work was queued, `200` when a current analysis already exists |
| GET | `/analyses?limit=20` | `package:read` | Most recently finished analyses made by the current ruleset (dashboard home) |
| GET | `/rules` | `package:read` | Every reportable rule with family, severity, weight and explanation, plus the analyzer version and ruleset hash |

> **Design change (M5):** the planned separate `/diff` and `/analyses/{id}` endpoints were
> folded into the package response (`analysis.diff`, `analysis.breakdown`): the dashboard
> always needs them together, and analyses are addressed by package version, not by ID.

Scoped npm names (`@scope/name`) are URL-encoded: `/packages/npm/%40scope%2Fname/1.0.0`.

### Scans
| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| POST | `/projects/{id}/scans` | `scan:write` | Submit a resolved package list |
| GET | `/scans/{id}` | `scan:read` | Status and per-package verdicts after policy |
| GET | `/projects/{id}/scans` | `scan:read` | History, paginated |

> **Added after 1.0.0:** `GET /api/v1/scans?limit=20` (`scan:read`, ≤ 50) lists the
> caller's organization's scans newest first, each with its verdict and counts as of now.
>
> **Implemented in M6, before projects exist:** `POST /api/v1/scans` and
> `GET /api/v1/scans/{id}[?final=true]`. Until projects and API keys arrive in M9, the
> policy is sent inside the scan request and stored on the scan. Gate decisions are
> computed when the scan is read, so polling shows analyses as they finish.
> `final=true` applies the policy's `on_timeout` to analyses that have not finished.
>
> Each item gets one gate verdict: `allow`, `pending`, `warn`, `error` or `block`. The
> worst item decides the scan, ranked block > error > warn > pending > allow, so a
> package that could not be checked is never let through quietly. In order:
> 1. A deny-list entry blocks.
> 2. A lockfile integrity hash that differs from the registry's blocks.
> 3. A known-malicious advisory (OSV `MAL-`) for the exact version blocks (M9).
> 4. An allow-list entry allows, unless its `expires` date (last valid day, UTC) has
>    passed (M9). Deny entries never lapse.
> 5. A failed fetch or analysis is an error.
> 6. Otherwise the score is compared with the thresholds.
> 7. A release younger than `min_release_age_hours` is held at warn at least.
>
> Git, file and foreign-registry entries are reported with the `on_unverifiable` verdict
> (default `warn`).

### Alerts (M9)
| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| GET | `/alerts?limit=50` | `scan:read` | Versions in this organization's scans that gained a known-malicious advisory after they were scanned, newest first (`limit` ≤ 200) |

A Celery beat task (`osv_check`, hourly by default, `PACKSENTINEL_OSV_CHECK_MINUTES`) sends
every seen version to the OSV batch API and stores `MAL-` advisories. Package responses
and scan items carry an `advisories` list, and the dashboard shows a banner.

### Policy, overrides, keys (planned)
| Method | Path | Scope |
|--------|------|-------|
| GET / PUT | `/projects/{id}/policy` | `scan:read` / `policy:write` |
| POST / DELETE | `/overrides` , `/overrides/{id}` | `policy:write` |
| POST / DELETE | `/api-keys`, `/api-keys/{id}` | `admin` |
| GET | `/audit-log` | `admin` |

### Health
`GET /healthz` (liveness), `GET /readyz` (DB + Redis reachable). No auth.

## Example: submit a scan

The M6 request (no project yet; the CLI builds it from `package-lock.json`):

```http
POST /api/v1/scans
Content-Type: application/json

{
  "source": "github-action",
  "commit_sha": "3f2a9e1",
  "policy": {"warn_threshold": 40, "block_threshold": 70, "min_release_age_hours": 72,
             "allow": [], "deny": [{"package": "event-stream@3.3.6", "reason": "known bad"}],
             "on_timeout": "error", "on_unverifiable": "warn"},
  "packages": [{"name": "express", "version": "4.21.2", "integrity": "sha512-...", "dev": false}],
  "unverifiable": [{"name": "internal-lib", "spec": "git+ssh://...", "reason": "not installed from a registry"}]
}
```

The planned project-scoped form, kept for M9:

```http
POST /api/v1/projects/7d1c.../scans
Authorization: Bearer psk_...
Content-Type: application/json

{
  "source": "ci",
  "commit_sha": "3f2a9e1",
  "packages": [
    {"ecosystem": "npm", "name": "express", "version": "4.21.2",
     "integrity": "sha512-..."},
    {"ecosystem": "npm", "name": "expresss", "version": "1.0.0",
     "integrity": "sha512-..."}
  ]
}
```

```http
HTTP/1.1 202 Accepted

{
  "scan_id": "a91f...",
  "status": "running",
  "pending": 1,
  "results": [
    {"name": "express", "version": "4.21.2", "verdict": "allow", "score": 4}
  ]
}
```

Finished result item:

```json
{
  "name": "expresss", "version": "1.0.0",
  "verdict": "block", "score": 86,
  "reason": "score >= block_threshold (70)",
  "top_findings": [
    {"rule_id": "meta.typosquat", "severity": "high",
     "message": "Name is 1 edit away from 'express' (top-100 package)"},
    {"rule_id": "static.install_script", "severity": "medium",
     "message": "postinstall: node setup.js"},
    {"rule_id": "static.env_harvest", "severity": "critical",
     "file": "setup.js", "line": 12,
     "message": "Serializes process.env and sends it over HTTPS"}
  ]
}
```

## Conventions

- **Errors** use RFC 9457 problem details: `{"type", "title", "status", "detail"}`.
- **Pagination**: cursor-based, `?cursor=…&limit=50` (max 200).
- **Idempotency**: `POST /scans` accepts an `Idempotency-Key` header so CI retries do not
  create duplicate scans.
- **Rate limits**: per API key, returned in `RateLimit-*` headers; `429` when exceeded.
- **Limits**: max 5,000 packages per scan request; request body max 2 MB.
- **CLI exit codes**: `0` pass, `1` warn (only fails if `--strict`), `2` block, `3` error.
