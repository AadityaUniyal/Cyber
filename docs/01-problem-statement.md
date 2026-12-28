# 01 · Problem Statement

## The problem in one sentence

Developers install third-party packages from npm and PyPI many times a day, and the tools
they rely on (`npm audit`, `pip-audit`, Dependabot, OSV-Scanner) can only warn about
packages that someone has **already reported**. A malicious package or a hijacked new
version is unprotected during the window between publication and takedown, which is
exactly when attackers win.

## Why this matters

Installing a package is running code. An npm `postinstall` script or a Python `setup.py`
runs with the developer's privileges on a laptop or a CI runner. Those machines hold
SSH keys, cloud credentials, registry tokens and source code.

Well-known incidents show the attack patterns this project targets:

| Year | Incident | Attack pattern |
|------|----------|----------------|
| 2018 | `event-stream` / `flatmap-stream` (npm) | New maintainer added a malicious dependency aimed at a crypto wallet app |
| 2021 | Dependency confusion (Alex Birsan's research) | Public package with the same name as a company's internal package |
| 2021 | `ua-parser-js` hijack (npm) | Maintainer account takeover, malicious versions with a miner and a credential stealer |
| 2022 | `torchtriton` (PyPI, PyTorch nightly) | Dependency confusion against a major ML project |
| 2025 | `chalk`, `debug` and others (npm) | Maintainer phished, crypto-stealing code pushed into very popular packages |
| 2025 | "Shai-Hulud" worm (npm) | Self-spreading malware that stole tokens and published infected versions of other packages |

> Verify each row against a primary source (vendor write-up or advisory) before you cite
> it in a report. Use the advisory IDs in [02-related-work.md](02-related-work.md).

Common thread: in most of these cases the malicious code arrived as a **new version of a
package people already trusted**, or as a **new package with a misleading name**. Known-CVE
scanners had nothing to match against at install time.

## The gap

1. **Reactive tools.** Advisory-database scanners are excellent for known vulnerabilities
   but, by design, are silent on malware nobody has reported yet.
2. **Capable tools exist only in pieces.** Open-source projects cover parts of the problem
   (heuristic static scanners, large-scale dynamic analysis pipelines), and paid products
   cover it well. There is no self-hostable, developer-facing system that combines static,
   dynamic, metadata and **version-diff** analysis, explains its verdict, and gates CI on it.
3. **Version updates are the blind spot.** Most tooling scores a package as a whole. An
   account takeover shows up most clearly as a *change*: version 1.4.2 suddenly has an
   install script, a network call and an obfuscated blob that 1.4.1 did not have.

## What PackSentinel does

PackSentinel analyzes a package version **before** it reaches a machine and returns a
verdict (`allow` / `warn` / `block`) with the evidence behind it.

- **Static analysis**: install scripts, obfuscation, dangerous APIs (process spawning,
  credential file access, environment harvesting, raw-IP network calls).
- **Metadata analysis**: package and version age, maintainer changes, typosquatting
  distance from popular names, missing or mismatched source repository, provenance.
- **Diff analysis**: what changed in capabilities since the previous version.
- **Dynamic analysis**: install and import the package in an isolated sandbox and record
  network, file and process activity.
- **Policy and CI gating**: scan a lockfile in CI and fail the build on `block`.

## Scope

**In scope (MVP):** npm packages, lockfile scanning in CI, a web dashboard, explainable
verdicts, a self-hosted deployment with Docker Compose.

**Next:** PyPI, a registry feed watcher that pre-analyzes new releases of popular packages,
alerts when an already-allowed version is re-classified.

**Out of scope:** vulnerability (CVE) scanning, which existing tools already do well;
protecting against malicious code in a project's own repository; packages from private
registries in the MVP.

## How we will know it works

Success is measured, not claimed. See [11-evaluation-plan.md](11-evaluation-plan.md).
The headline numbers are:

- **Recall** on a labeled set of real malicious npm packages.
- **False-positive rate** on popular, legitimate packages at the `block` threshold.
- **Time to verdict** for cached and fresh packages.
