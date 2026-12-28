# 12 · Roadmap and Milestones

Planned for about 12 weeks of part-time work. Each milestone ends with something that
runs and can be demonstrated. Dates are set when the milestone starts.

| # | Milestone | Deliverable | Done when |
|---|-----------|-------------|-----------|
| M0 | **Planning** | This `docs/` folder, ADRs | Docs reviewed, scope agreed |
| M1 | **Skeleton** | Monorepo, `docker compose` with Postgres/Redis/S3 storage, FastAPI `/healthz`, Next.js shell, CI (lint, types, tests, gitleaks) | `docker compose up` works; CI green |
| M2 | **Ingestion** | Fetcher for npm metadata and tarballs, SHA-512 check, safe extractor, artifact storage, DB models + migrations | `analyze npm:left-pad@1.3.0` stores the artifact; zip-slip and tar-bomb tests pass |
| M3 | **Static analysis v1** | Rule engine, first ~12 static rules with positive/negative fixtures | Findings stored and visible through the API |
| M4 | **Metadata + diff** | Typosquat check against top-N list, maintainer/age signals, capability diff | `diff.*` findings for a synthetic hijack fixture |
| M5 | **Scoring + lookup UI** | Scorer, verdicts, package lookup page with evidence and diff view | Dashboard shows a verdict and its breakdown |
| M6 | **CI gate** | Lockfile parser, scans API, policy, CLI exit codes, GitHub Action, PR comment | A demo repo's PR is blocked by a fixture package |
| M7 | **Dynamic sandbox v1** | npm sandbox image, gVisor profile, DNS sinkhole, strace capture, honeytokens | `dyn.honeytoken_exfil` fires on a benign test fixture that simulates exfiltration |
| M8 | **Evaluation** | Dataset loaders, harness, report with metrics, baselines, ablation, failure analysis | `eval/REPORT.md` published with frozen rule set |
| M9 | **Hardening + release** | Threat-model mitigations verified, auth/roles, audit log, rate limits, alerts from OSV, demo deployment | Security checklist complete; v1.0.0 tagged |

**Stretch goals (only after M9):** PyPI support, registry feed watcher that pre-analyzes
new releases of popular packages, learned scoring model, SARIF export, VS Code extension,
npm registry proxy mode.

## Working agreement

- One milestone = one GitHub milestone with issues; one issue ≈ one focused branch of work.
- Each commit is one logical change with a Conventional Commit message (see
  [CONTRIBUTING.md](../CONTRIBUTING.md)).
- Update the relevant doc in the same commit when a design decision changes, or add an ADR.

## Risks

| Risk | Impact | Mitigation |
|------|--------|------------|
| Sandbox on Windows is not safe for real malware | High | Use a Linux VM for dynamic analysis; enforce the `runsc` check in code |
| Dataset access delayed (request-only datasets) | Medium | Start with the openly available dataset; request others in week 1 |
| High false-positive rate on legit installers | Medium | Diff signals, dampeners, allowlist; report FPR honestly |
| Scope creep (PyPI, ML, proxy) | High | Stretch goals only after M9 |
| Registry rate limits | Low | Cache aggressively, back off, identify the client honestly |
