# Changelog

## 1.0.0 (2026-12-29)

First release. PackSentinel checks npm package versions for malicious behavior before
they are installed and gates pull requests on the result.

- **Analysis:** static rules (install scripts, obfuscation, credential-file access,
  exfiltration), version diff against the previous release, registry metadata
  (age, maintainer changes, typosquatting, provenance), and an optional sandbox run with
  honeytokens. Each verdict comes with its per-rule score breakdown.
- **Gate:** `packsentinel scan` and the GitHub Action judge a whole lockfile under a
  policy kept in the repository: thresholds, a cooldown for new releases, allow and deny
  lists (allow entries can expire), and integrity checks against the registry.
- **Known malware:** an hourly OSV check flags versions later reported as malicious; they
  are blocked even when allow-listed and listed at `GET /api/v1/alerts`.
- **API security:** scoped, hashed, expiring API keys; per-organization scans; an
  append-only audit log; per-key rate limits.
- **Dashboard:** package reports, rule catalog, advisory banner, Content-Security-Policy.
- **Evaluation:** 0.4% of 500 popular releases flagged at warn and none blocked, with
  bootstrap confidence intervals ([eval/REPORT.md](eval/REPORT.md)).

Known limitations: recall on real malware has not been measured yet (it needs the
isolated gVisor host), and the sandbox has only run benign fixtures. See
[docs/13-security-verification.md](docs/13-security-verification.md).
