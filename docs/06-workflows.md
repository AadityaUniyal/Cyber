# 06 · Core Workflows

## W1 · CI lockfile scan (the main workflow)

```mermaid
sequenceDiagram
  autonumber
  participant CI as CI runner (CLI)
  participant API as API service
  participant DB as PostgreSQL
  participant Q as Redis queue
  participant W as Workers

  CI->>CI: Parse package-lock.json → list of (name, version, integrity)
  CI->>API: POST /api/v1/scans {project, commit, packages[]}
  API->>DB: Look up cached verdicts by (name, version, integrity, analyzer_version)
  API->>Q: Enqueue analysis for unknown packages (deduplicated)
  API-->>CI: 202 {scan_id, known verdicts, pending count}
  loop until done or timeout (default 5 min)
    CI->>API: GET /api/v1/scans/{id}
    API-->>CI: status + verdicts so far
  end
  W->>DB: Write analyses + findings as they finish
  CI->>CI: Apply policy → exit 0 (pass), 1 (warn), 2 (block), 3 (error)
  CI->>API: (optional) post PR comment via GitHub Action
```

**Only scan what changed.** The CLI can diff the lockfile against the base branch and
send only added or upgraded packages, which keeps PR scans fast.

**Failure modes:**
- API down → follow the project's `fail_open` / `fail_closed` (default closed).
- Timeout with pending packages → treat pending as `warn` or `block`, per policy.
- Package not found in registry → `error`, reported, never silently allowed.

## W2 · Analysis pipeline for one package version

```mermaid
flowchart TD
  A[Job: analyze npm:name@version] --> B{Cached result for this<br/>hash + analyzer version?}
  B -- yes --> Z[Return cached verdict]
  B -- no --> C[Fetch metadata + tarball]
  C --> D{SHA-512 matches<br/>registry integrity?}
  D -- no --> X[Verdict: error, alert]
  D -- yes --> E[Store artifact in object storage]
  E --> F[Fetch previous version, same task]
  F --> G1[Static analysis]
  F --> G2[Metadata analysis]
  F --> G3[Diff analysis]
  G1 & G2 & G3 --> H{Dynamic needed?<br/>install script, score ≥ threshold,<br/>or policy says always}
  H -- yes --> I[Dynamic analysis in sandbox]
  H -- no --> J[Scorer]
  I --> J
  J --> K[Persist score, verdict, findings]
  K --> L[Notify waiting scans + webhooks]
```

Static, metadata and diff analysis run **in parallel** (a Celery chord); the scorer runs
when they finish. Each job is idempotent: re-running it with the same inputs gives the
same result and does not create duplicate rows.

## W3 · Package lookup from the dashboard

1. User searches `left-pad@1.3.0`.
2. Cached → show verdict, score breakdown, findings with file/line, and the version diff.
3. Not cached → enqueue, show progress (polling or server-sent events), render when done.

## W4 · Override a verdict

1. Security engineer opens a `block`ed package and clicks **Override**.
2. Must choose scope (this project / whole org), expiry date and a written reason.
3. Override is stored and written to the audit log; future scans honor it until expiry.
4. Overrides are pinned to the exact version **and** hash. A new version is analyzed fresh.

## W5 · Re-classification alert

1. A scheduled job syncs new OSV `MAL-` entries for npm.
2. For each entry, find recorded scans that included that package version.
3. Mark the analysis as `malicious (external)`, alert affected projects by webhook/email,
   and show it on the dashboard with the list of affected commits.

## W6 · Rule update

1. A new rule is added to `packages/rules` with its tests; CI checks that it fires on its
   positive fixtures and not on the negative ones.
2. On deploy, the rule-set hash changes. Recently scanned and popular packages are
   re-analyzed in the background; others are re-analyzed lazily on their next request.
