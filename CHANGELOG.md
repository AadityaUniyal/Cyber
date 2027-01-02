# Changelog

## Unreleased

- **Signed verdicts:** finished scans are signed as in-toto statements with the SLSA
  Verification Summary predicate in DSSE envelopes (Ed25519).
  `GET /api/v1/scans/{id}/attestation`, `GET /api/v1/attestation/key`,
  `packsentinel scan --attestation` and `packsentinel verify`; dashboard download links.
- **Anchored audit log:** `GET /api/v1/audit/checkpoint` signs the chain head; the Audit
  anchor workflow records it daily in Rekor; `packsentinel-admin verify-audit
  --checkpoint` detects a rebuilt or truncated log.
- **Traceable threat model:** T15 to T17 added; a test fails CI when evidence cited in
  docs/13 no longer exists.
- **pnpm lockfiles:** `packsentinel scan` and the Action read `pnpm-lock.yaml` (v9),
  with dev-only detection and install chains through pnpm snapshots.
- **Fixed:** a package holding one file over the 50 MB per-file cap (such as a native
  binary) no longer fails analysis; the file is counted, not extracted, and the analysis
  is marked truncated.
- **Self gate:** CI runs PackSentinel on its own dashboard lockfile (105 production
  packages) and verifies the signed verdict; release wheels carry SLSA build provenance.
- **Fewer false warnings on bundles (engine 0.3.0):** `static.env_harvest` no longer
  treats an environment walk and a network call far apart in a large bundled file as a
  harvest (confidence 0.3 instead of 0.8). next@16.5.3 drops from warn (49) to allow
  (36). On the popular-500 set, run after the ruleset freeze and so exploratory, two
  scores fall (playwright, vite) and the flagged counts stay at 2 (warn) and 0 (block);
  eval/REPORT.md still reports the frozen engine 0.2.0.
- **Escaped strings are decoded (engine 0.4.0):** `static.encoded_string_run` now reads
  what each run decodes to. Hidden ASCII text counts fully, binary data at half weight,
  and code-page tables (runs of only non-ASCII letters) not at all. next@16.5.3 drops
  from 36 to 24. The rule fires on none of the popular-500 set, so that set shows no
  change either way.

## 1.1.0 (2027-01-01)

Security-engine release: each verdict now says which attack techniques it saw, whether
the tarball was built where it claims, and how far a bad package reaches into a project.

- **MITRE ATT&CK:** every rule maps to ATT&CK Enterprise techniques; package reports
  group findings into a kill chain by tactic, and the rule catalog links each technique.
- **Provenance:** npm Sigstore attestations are verified during ingest with sigstore-js
  (Fulcio certificate, Rekor inclusion, in-toto subject against the downloaded tarball's
  SHA-512). A failed signature or a build from a different repository than the package
  declares adds points (`meta.provenance_invalid`, `meta.provenance_repo_mismatch`).
- **Blast radius:** lockfile scans record which direct dependency pulls in each package
  and the install chain to it; the scan report ranks direct dependencies by the flagged
  packages they bring in, and the CLI prints "via a > b > c".
- **Tamper-evident audit log:** entries are hash-chained; `packsentinel-admin
  verify-audit` detects edits, deletions and reordering and prints the chain head.
- **SBOM:** `GET /api/v1/scans/{id}/sbom` exports a scan as CycloneDX 1.6, downloadable
  from the scan report.
- **Dashboard:** installable web app (manifest, icons, offline page; verdicts are never
  served from cache), scan history and scan reports, alerts page, responsive navigation.
- **Demo:** a free public demo from a Render Blueprint, with the API and worker in one
  container.
- **Evaluation:** on the same 500 popular releases, GuardDog 3.2.0's `threat-*` rules
  flagged 3.6% against PackSentinel's 0.4% at warn and 0% at block
  ([eval/REPORT.md](https://github.com/AadityaUniyal/Cyber/blob/v1.1.0/eval/REPORT.md)).

Known limitations: recall on real malware is still not measured (it needs the isolated
gVisor host). The audit chain head must be stored outside the database to detect a full
rewrite. See [docs/15-security-engine.md](https://github.com/AadityaUniyal/Cyber/blob/v1.1.0/docs/15-security-engine.md).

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
