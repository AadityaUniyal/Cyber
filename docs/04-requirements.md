# 04 · Requirements

## Functional requirements

### FR-1 Package ingestion
- FR-1.1 Fetch metadata and the tarball for `npm:<name>@<version>` from the public registry.
- FR-1.2 Verify the tarball against the registry's integrity hash (SHA-512) before analysis.
- FR-1.3 Store the original artifact in object storage, keyed by its hash.
- FR-1.4 Fetch the previous published version too, for diff analysis.

### FR-2 Analysis
- FR-2.1 Static analysis of package contents using versioned rules (see [07-detection-engine.md](07-detection-engine.md)).
- FR-2.2 Metadata analysis (age, maintainers, typosquatting, repository, provenance).
- FR-2.3 Diff analysis against the previous version.
- FR-2.4 Dynamic analysis in an isolated sandbox, triggered by policy (for example when
  the package has an install script or the static score is above a threshold).
- FR-2.5 Produce a score (0–100), a verdict (`allow`, `warn`, `block`) and a list of
  findings, each with rule ID, severity, file, line and evidence.
- FR-2.6 Re-analyze when the rule set or analyzer version changes.

### FR-3 Scanning and policy
- FR-3.1 Accept a lockfile's resolved package list and return per-package verdicts.
- FR-3.2 Answer immediately for cached verdicts; analyze unknown packages asynchronously.
- FR-3.3 Apply project policy: score thresholds, minimum release age, allowlist, denylist,
  fail-open vs fail-closed.
- FR-3.4 Record every scan with project, commit SHA and source (CLI, CI, dashboard).

### FR-4 Interfaces
- FR-4.1 REST API, versioned under `/api/v1` (see [09-api-design.md](09-api-design.md)).
- FR-4.2 CLI for local and CI use.
- FR-4.3 GitHub Action wrapping the CLI.
- FR-4.4 Web dashboard: package lookup, scan history, findings, policy editor, overrides.

### FR-5 Accounts and access
- FR-5.1 Organizations, projects, users with roles (`owner`, `admin`, `member`, `viewer`).
- FR-5.2 Scoped API keys (`scan:write`, `package:read`, `policy:write`), stored hashed.
- FR-5.3 Audit log of policy changes, overrides and key management.

### FR-6 Alerts (Should)
- FR-6.1 Ingest OSV `MAL-` advisories; if a package in a recorded scan matches, alert.
- FR-6.2 Notify by webhook (Slack-compatible) and email.

## Non-functional requirements

Targets below are starting goals. The evaluation will report actual numbers.

| ID | Category | Requirement |
|----|----------|-------------|
| NFR-1 | Performance | Cached verdict lookup: p95 < 300 ms |
| NFR-2 | Performance | Fresh static + metadata + diff analysis: p50 < 30 s, p95 < 90 s |
| NFR-3 | Performance | Dynamic analysis: hard timeout 180 s per package |
| NFR-4 | Accuracy | False-positive rate < 2% at the `block` threshold on the top 1,000 npm packages |
| NFR-5 | Accuracy | Recall ≥ 80% on the held-out malicious test set |
| NFR-6 | Security | Analyzed code never runs outside the sandbox; sandbox has no credentials and no host mounts |
| NFR-7 | Security | All package-derived text is treated as untrusted (escaped in UI, size-limited, never executed) |
| NFR-8 | Reliability | Workers are idempotent; a crashed job is retried at most 3 times, then marked `error` |
| NFR-9 | Explainability | Every point of a score maps to a finding the user can read |
| NFR-10 | Reproducibility | Each analysis stores analyzer version and rule-set hash; results are reproducible |
| NFR-11 | Operability | Whole stack starts with one `docker compose up` |
| NFR-12 | Maintainability | Rules live as data files with tests; CI runs lint, types, tests and security scans |

## Constraints and assumptions

- Development machine is Windows with Docker Desktop (WSL2). gVisor is Linux-only, so the
  hardened sandbox runs on a Linux host; local development uses a weaker Docker profile
  and must never be used on real malware samples. See [10-threat-model.md](10-threat-model.md).
- The public registries' terms and rate limits must be respected (caching, backoff).
- Free and open-source dependencies only.
