# 03 · Users and User Stories

## Personas

### P1 · Riya, application developer
Works on a Node.js service. Adds two or three new dependencies a week and runs
`npm update` regularly. Does not have time to read package source code.
**Needs:** a fast yes/no before installing, and a short reason when the answer is no.

### P2 · Arjun, DevOps / platform engineer
Owns the CI pipelines for a team of 10–30 developers. CI runners hold deployment
credentials.
**Needs:** a CI step that blocks risky dependencies, configurable per project, with few
false alarms so developers do not learn to ignore it.

### P3 · Meera, security engineer (or the college IT security lead)
Responsible for the org's software supply chain.
**Needs:** one view of which projects use which packages, alerts when something already
in use turns out to be malicious, and an audit trail of overrides.

### P4 · Student researcher
Studies supply-chain attacks.
**Needs:** reproducible evaluation, readable detection rules, exportable findings.

## User stories (MVP)

Priority uses MoSCoW: **M**ust, **S**hould, **C**ould.

| ID | As a… | I want to… | So that… | Pri |
|----|-------|-----------|----------|-----|
| US-01 | developer | look up `name@version` and get a verdict with evidence | I can decide before installing | M |
| US-02 | developer | see *what changed* since the previous version | I can spot a hijacked update | M |
| US-03 | platform engineer | run a CLI in CI that scans the lockfile and fails on `block` | risky packages never reach the runner | M |
| US-04 | platform engineer | set thresholds, a release-age cooldown and an allowlist per project | the gate fits each team | M |
| US-05 | platform engineer | get a PR comment summarizing new or changed dependencies | reviewers see risk in context | S |
| US-06 | security engineer | see all scans and flagged packages across projects | I know our exposure | M |
| US-07 | security engineer | be alerted when a package we allowed is re-classified as malicious | we can respond quickly | S |
| US-08 | security engineer | override a verdict with a reason that is logged | false positives do not block work, and overrides are auditable | M |
| US-09 | researcher | read every rule and its rationale | the system is explainable and reviewable | S |
| US-10 | researcher | export findings as JSON / SARIF | I can analyze results elsewhere | C |
| US-11 | admin | create API keys with limited scopes for CI | a leaked CI key cannot change policy | M |

## Acceptance criteria examples

**US-03 (CI gate)**
- Given a `package-lock.json` with one package whose verdict is `block`,
  when `packsentinel scan` runs, then it exits with code `2` and prints the package,
  score and top three findings.
- Given all packages are `allow`, the CLI exits `0`.
- Given the API is unreachable, the CLI follows the project's `fail_open` / `fail_closed`
  setting (default: fail closed) and says so clearly.

**US-02 (diff)**
- Given `foo@1.0.1` adds a `postinstall` script absent in `foo@1.0.0`, the verdict for
  `1.0.1` includes a finding `diff.new_install_script` that names the script.
