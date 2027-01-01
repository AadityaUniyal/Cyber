# 10 · Threat Model (of PackSentinel itself)

A tool that downloads and runs malware is itself a target. This page applies STRIDE to
PackSentinel. Every mitigation here should become a test, a config check or a code-review
item.

## Assets

1. Org data: which packages each project uses (reveals tech stack), scan history, policies.
2. Credentials: API keys, session cookies, database and object-storage credentials.
3. Integrity of verdicts: an attacker who can turn `block` into `allow` defeats the product.
4. The analysis infrastructure: hosts that execute untrusted code.

## Trust boundaries

```mermaid
flowchart LR
  U[Users / CI] -- TB1: internet --> API
  API -- TB2 --> DB[(Postgres)]
  API -- TB2 --> Q[(Redis)]
  Q -- TB3 --> W[Static workers<br/>parse untrusted archives]
  Q -- TB4: separate host --> S[Sandbox<br/>executes untrusted code]
  W -- TB5 --> REG[(Public registry)]
  S -. egress only to sinkhole .-> SINK[DNS sinkhole + logger]
```

TB4 is the most important boundary in the system.

## STRIDE analysis

| # | Threat | Category | Where | Mitigation |
|---|--------|----------|-------|------------|
| T1 | Malicious package escapes the sandbox and takes over the host | Elevation | Sandbox | gVisor `runsc`; non-root user; `--cap-drop=ALL`; `no-new-privileges`; seccomp; read-only root FS; no host mounts; CPU/memory/pids/time limits; dedicated VM rebuilt regularly |
| T2 | Sandbox reaches internal services (DB, Redis, cloud metadata `169.254.169.254`) | Elevation / Info disclosure | Sandbox network | Separate host and network; egress only to the sinkhole; block metadata IPs; no secrets in the sandbox environment, only honeytokens |
| T3 | Archive attacks: path traversal ("zip slip"), symlinks, tar/zip bombs, huge files | Tampering / DoS | Static workers | Extract with a safe extractor: reject absolute paths, `..`, symlinks and hard links; cap total size, file count and per-file size; extract into a per-job temp dir |
| T4 | Analyzer DoS with pathological inputs (huge minified files, regex blowup) | DoS | Static workers | Per-file size limits, Semgrep/YARA timeouts, job time limits, worker memory limits |
| T5 | Stored XSS through package content (README, file names, evidence snippets) shown in the dashboard | Tampering | Web | Treat all package-derived text as untrusted; React escaping only, no `dangerouslySetInnerHTML`; render README as escaped text or sanitized Markdown; strict CSP. *M5:* evidence, messages and file paths also pass through `revealInvisible()`, which shows bidirectional overrides and zero-width/control characters as `⟦U+202E⟧` so evidence cannot be visually disguised (Trojan Source); the browser never calls the API directly |
| T6 | SSRF through user-provided package names or registry URLs | Info disclosure | Fetcher | Only allow-listed registry hosts; validate names against the ecosystem's grammar; never fetch arbitrary URLs from tarball metadata |
| T7 | Cache poisoning: different bytes served under the same name@version | Tampering | Fetcher / cache | Verify registry SHA-512; cache key includes the integrity hash |
| T8 | Stolen CI API key used to change policy or add allowlist entries | Elevation | API | Scoped keys (CI keys get `scan:write` only); keys stored hashed; expiry; revocation; audit log |
| T9 | Brute force / credential stuffing on login | Spoofing | API | Rate limiting, lockout with backoff, strong password hashing (Argon2id), optional SSO |
| T10 | Cross-org data access (IDOR) | Info disclosure | API | Every query scoped by `org_id` from the authenticated principal; authorization tests per endpoint |
| T11 | Override abuse hides a malicious package | Repudiation / Tampering | API | Overrides require a reason and an expiry, are pinned to version + hash, and are audit-logged |
| T12 | Evasion: package detects the sandbox or delays its payload | Tampering (of verdict) | Detection | Realistic environment, honeytokens, combine static + diff signals; documented as a known limitation |
| T13 | PackSentinel's own dependencies are compromised | All | Build | Lockfiles with hashes, Dependabot, dependency review in CI, run PackSentinel on its own lockfile |
| T14 | Secrets committed to the repo | Info disclosure | Repo | `.gitignore`, `.env.example` only, gitleaks in CI |
| T15 | A verdict is forged or edited after the fact (in the database, the dashboard relay or a CI artifact) to let a package through | Tampering / Spoofing | API, web, CI | Finished scans are signed (DSSE + in-toto, Ed25519) with a key only the API holds; `packsentinel verify` checks them offline and proves a tarball is named by its SHA-512 |
| T16 | Someone with database write access rewrites the audit log and re-hashes the chain so it verifies again | Repudiation / Tampering | Database | Hash-chained log plus signed head checkpoints recorded daily in Sigstore's Rekor log; `verify-audit --checkpoint` fails when the chain no longer holds a recorded head |
| T17 | A tarball was not built from the repository it claims (stolen publish token, tampered build) | Spoofing / Tampering | Detection | npm Sigstore provenance is verified against the downloaded tarball's SHA-512 and the declared repository; a bad signature or another repository adds points |

## Local development warning

On Windows with Docker Desktop, gVisor is not available. The local sandbox profile is for
**benign test fixtures only**. Real malware samples are only opened on the isolated Linux
sandbox host. The evaluation harness must refuse to run samples when the sandbox runtime
is not `runsc` unless an explicit, logged override flag is set.

As implemented (M7), the runner refuses `runc` unless `PACKSENTINEL_SANDBOX_ALLOW_WEAK_RUNTIME`
is set **and** the package belongs to the demo registry scope (`@packsentinel-demo`); the
setting is refused in production. The weak runtime is recorded on the analysis.

Known limitations of the M7 sandbox:

- **TLS inspection is visible.** The sandbox sets `NODE_TLS_REJECT_UNAUTHORIZED=0` so the
  sinkhole can read HTTPS payloads. A package can check this and stay quiet (T12).
- **The local demo mounts the Docker socket.** `compose.sandbox.yaml` gives the sandbox
  worker the host's Docker socket, which is root on the host. It is for development
  only; a deployment runs the sandbox worker on its own host (T1, T2).
- **One install, one import.** Payloads behind a timer, a date check or a specific code
  path are not triggered (T12).

## Security checklist for each milestone

- [ ] New endpoint has an authorization test (wrong org → 404, missing scope → 403).
- [ ] New input is validated by a Pydantic schema with size limits.
- [ ] New UI that shows package data has an XSS test fixture.
- [ ] CI security jobs (Semgrep, gitleaks, dependency review) pass.
