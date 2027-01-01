# 13 · Security Verification (M9)

This page checks each threat in [10 · Threat Model](10-threat-model.md) against the code as
built. **Verified** means the control exists and a test or CI job exercises it.
**Partial** means some of the planned control exists; the gap is named. **Open** means it is
a known limitation. File and test names are the evidence; run them, don't trust this page.
`tests/test_traceability.py` fails CI if a test or file named here no longer exists.

Checked on 2026-12-29 at the commit that adds this file.

| ID | Threat | Status | Evidence | Gap |
|----|--------|--------|----------|-----|
| T1 | Sandbox escape | Partial | `sandbox/runner.py`: `runsc` required (`runc` only for the `@packsentinel-demo` scope with an explicit setting, refused in production), non-root, `--cap-drop ALL`, `no-new-privileges`, `--read-only`, pids/memory/CPU/time limits; `test_sandbox_runner.py` | gVisor has only been exercised in design so far: the local demo runs benign fixtures under `runc`. A run on the isolated Linux host is still to do (M8 real-malware recall) |
| T2 | Sandbox reaches internal services | Partial | Each run gets its own `docker network create --internal` network with the sinkhole as its only peer; the environment holds only fresh honeytokens (`make_honeytokens`) | `compose.sandbox.yaml` mounts the Docker socket for the local demo (documented in doc 10). A deployment must put the sandbox worker on its own host |
| T3 | Archive attacks | Verified | `archive.py` `safe_extract_tgz`; `test_archive.py`: traversal, absolute paths, links and special files, write-through-symlink, duplicates, gzip bomb, total size, stream padding, file count, setuid bits, corrupt archives, cleanup on failure; a file over the per-file cap is counted but not written, and still counts toward the total and bomb limits | none |
| T4 | Analyzer DoS | Partial | Files over 2 MB are not pattern-scanned (`MAX_SCANNED_FILE_BYTES`); per-file 50 MB and 20,000-file limits on extraction; packument 64 MB and tarball 200 MB download caps; Celery `task_time_limit=300`, soft 240. Extraction is linear since `e44876e` | No worker memory limit in `compose.yaml`; set one in a deployment |
| T5 | Stored XSS | Verified | No `dangerouslySetInnerHTML` in `apps/web/src`; React escaping only; `revealInvisible()` with `tests/display.test.ts`; Content-Security-Policy with no third-party origins, `object-src 'none'`, `frame-ancestors 'none'`, `connect-src 'self'` (`next.config.ts`); the browser never calls the API | The CSP allows inline scripts: Partial Prerendering cannot carry a per-request nonce. React escaping remains the primary control |
| T6 | SSRF | Verified | `NpmRegistryClient` `allowed_hosts`, HTTPS only; names validated against the npm grammar (`validate_npm_name`); path parameters length-capped; `test_refuses_tarball_urls_outside_the_allowlist`, `test_plain_registry_still_refuses_http_even_on_an_allowed_host`, `test_insecure_dev_registry_accepts_only_its_own_origin` | none |
| T7 | Cache poisoning | Verified | Tarballs are verified against the registry SHA-512 (SHA-1 only when that is all the registry has) and stored under a key derived from the hash (`artifact_key`); lockfile integrity is compared at the gate; `test_tampered_tarball_fails_integrity_check`, `test_integrity_mismatch_blocks_even_allow_listed` | none |
| T8 | Stolen CI key | Verified | Scoped keys (`apikeys.Scope`), SHA-256 hashes only, expiry, revocation, `last_used_at`, audit log; policy cannot be changed through the API at all; `test_auth.py`: `test_scopes_are_enforced`, `test_unknown_revoked_and_expired_keys_are_401`, `test_writes_are_audited_and_last_use_recorded` | none for the current surface |
| T9 | Brute force on login | Not applicable yet | There is no password login. Keys carry 240 random bits; every scoped endpoint is rate limited per key or per client IP (`ratelimit.py`, `test_ratelimit.py`, `test_rate_limit_per_key_with_headers`) | Argon2id, lockout and SSO apply when a dashboard login is built |
| T10 | Cross-org access (IDOR) | Verified | Scans and alerts are filtered by the principal's `org_id`, and another org's scan is `404`; `test_scans_are_private_to_their_organization`, `test_alerts_are_private_and_need_scan_read` | Package data is global by design (doc 08) |
| T11 | Override abuse | Partial | Allow entries need a reason (≤ 500 chars), can be pinned to `name@version`, and can expire (`ListEntry.expires`, `test_allow_entries_lapse_after_their_last_day`). They live in the repository, so changes go through code review, and each scan stores the policy it was judged under. Known-malicious advisories and integrity mismatches override the allow list | Entries are not pinned to a tarball hash, and expiry is optional |
| T12 | Sandbox evasion | Open | Documented limitation (doc 10): visible TLS inspection, one install and one import. Static, diff and metadata signals do not depend on the payload running; OSV advisories catch reported cases (median report lag 2.2 days, doc 11) | Inherent to dynamic analysis |
| T13 | Compromised dependencies | Verified | `uv.lock` and `pnpm-lock.yaml` installed with `--frozen` / `--frozen-lockfile`; Dependabot; dependency review, `pip-audit --strict` and `pnpm audit` in `security.yml`; `self-gate.yml` runs PackSentinel on `apps/web/pnpm-lock.yaml` and verifies the signed verdict | PackSentinel's own Python dependencies are not gated: the engine analyzes npm packages only |
| T14 | Secrets in the repo | Verified | `.gitignore`, `.env.example` only; gitleaks and Semgrep `p/secrets` in `security.yml`; GitHub push protection; tests build key-like strings at runtime | none |
| T15 | Forged or edited verdict | Verified | `attestation.py` (DSSE, in-toto v1, SLSA Verification Summary, Ed25519 from an API-only seed); `packsentinel verify`; `test_pae_matches_the_dsse_spec_example`, `test_edited_payload_is_rejected`, `test_a_forged_signature_under_the_right_key_id_is_rejected`, `test_node_crypto_verifies_the_envelope_independently`, `test_allowed_scan_passes_and_tampering_breaks_it`, `test_tampered_verdict_is_not_verified`, `test_a_tarball_outside_the_verdict_is_not_verified` | A long-lived key, not a short-lived Sigstore certificate; no published key history |
| T16 | Audit log rewritten and re-hashed | Verified | `audit_chain.py` checkpoints; `GET /api/v1/audit/checkpoint`; `audit-anchor.yml` records signed heads in Rekor (first entry: log index 4687627637, 2027-01-01); `test_a_rebuilt_chain_verifies_alone_but_contradicts_a_recorded_head`, `test_truncation_below_a_recorded_head_is_detected`, `test_verify_audit_checks_signed_checkpoints`, `test_audit_checkpoint_is_signed_and_matches_the_chain_head` | Changes after the latest anchor are covered only by the chain until the next daily run |
| T17 | Build not from the claimed repository | Verified | `provenance.py` with sigstore-js (`provenance-js/verify.mjs`); rules `meta.provenance_invalid`, `meta.provenance_repo_mismatch`; `test_real_bundle_verifies_and_a_forged_signature_does_not`, `test_a_different_tarball_is_invalid`, `test_a_personal_signing_identity_is_invalid`, `test_provenance_built_from_another_repository` | Only packages that publish provenance are covered; most npm packages do not |

## Security checklist (M9)

- [x] New endpoints have authorization tests: `/alerts` (scope and org), `/scans`
  (scope and org), `/packages/.../analyze` (scope, `test_scopes_are_enforced`). Wrong org → 404, missing scope → 403.
- [x] New input is validated by Pydantic with size limits (`limit` ≤ 200 on `/alerts`;
  list entries ≤ 471 / 500 characters; organization and key names are capped at 100 characters in the database).
- [x] New UI that shows package data escapes it: the advisory banner renders IDs and
  summaries as text, and the advisory link is built with `encodeURIComponent`.
- [x] CI security jobs (Semgrep, gitleaks, dependency review, audits) pass on the pushed
  M9 commits (Security, CI and Demo gate workflows green on `035ac0c`).

## Still needed before a real deployment

1. Run the sandbox under gVisor on a dedicated Linux host, without the Docker socket mount.
2. Set worker memory limits and turn on `PACKSENTINEL_AUTH_REQUIRED` (production refuses
   to start without it).
3. Put the API behind TLS; it does not terminate TLS itself.
