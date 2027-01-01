# 15 · Security Engine Features (M10)

Four features that turn findings into answers a security team acts on. Each one is
tested; the limits are stated next to it.

## MITRE ATT&CK mapping

Every rule states which ATT&CK Enterprise techniques its finding is evidence of
([`packages/rules/src/packsentinel_rules/attack.py`](../packages/rules/src/packsentinel_rules/attack.py)).
A package report groups its risk findings by tactic in kill-chain order, for example
Initial Access (T1195.001) → Execution (T1059.007) → Credential Access (T1552.001) →
Exfiltration (T1041). The rules page lists each rule's techniques with links to MITRE.

- A test fails if a rule ships without an explicit mapping (an empty one is allowed).
- Context signals (package age, size jump, missing repository link) map to nothing on
  purpose: they describe circumstances, not attacker behavior.
- Trust signals and zero-weight notes never appear in the chain.

## Dependency blast radius

`packsentinel scan` rebuilds the lockfile's dependency graph using Node's resolution
order (nearest `node_modules/<name>` walking up to the root), so hoisted and nested
copies resolve to the version that actually installs
([`lockfile.py`](../packages/core/src/packsentinel_core/lockfile.py)). For every package
it records:

- `introduced_by`: the project's direct dependencies whose install pulls it in;
- `path`: the shortest chain from a direct dependency to it, production dependencies
  preferred on a tie.

The scan report ranks direct dependencies by the flagged packages they bring in (worst
verdict first), which is where an upgrade or replacement removes the most risk. The CLI
and the pull-request comment show the chain under each flagged package
(`via express > body-parser > qs`). lockfileVersion 1 has no graph, so the fields stay
empty.

## Tamper-evident audit log

Each audit entry stores a sequence number, the previous entry's hash and its own hash,
`sha256(prev_hash + canonical JSON of the entry)`
([`audit_chain.py`](../packages/core/src/packsentinel_core/db/audit_chain.py)). Appends
are serialized with a PostgreSQL advisory lock, and the sequence number is unique, so
concurrent writers cannot fork the chain.

```
packsentinel-admin verify-audit
audit chain intact: 42 entries
head: 42 06589662c6b24f1a0fa977d7ebfc529ef301e43d33103a9935a47dca11b39f02
```

It exits 1 and names the first bad entry if one was edited, deleted or reordered.
Entries written before this feature are reported as older and unchained, not hashed after
the fact.

**Anchoring the head.** A chain alone cannot stop someone with write access to the
database from rebuilding it from the entry they changed: the rebuilt chain re-hashes
cleanly. So the head is recorded where they cannot write:

1. `GET /api/v1/audit/checkpoint` returns the head (sequence number and hash) as an
   in-toto statement signed with the verdict key (DSSE, Ed25519). It reveals nothing else.
2. The [Audit anchor](../.github/workflows/audit-anchor.yml) workflow fetches it daily,
   checks its signature, and records it in Sigstore's public transparency log (Rekor),
   signed keylessly with the workflow's GitHub OIDC identity. The run summary links the
   Rekor entry; the checkpoint, its Sigstore bundle and the key are kept as an artifact.
3. An auditor checks the live database against any anchored checkpoint:

```
packsentinel-admin verify-audit --checkpoint checkpoint.json --key key.pem
audit chain intact: 57 entries
consistent with 1 recorded checkpoint(s)
```

A rebuilt or truncated log fails with `audit chain contradicts recorded head(s) …`.
Evidence: `test_a_rebuilt_chain_verifies_alone_but_contradicts_a_recorded_head` and
`test_verify_audit_checks_signed_checkpoints` rebuild the chain exactly as an attacker
would and show the checkpoint catches it.

Limits: entries changed after the latest anchor are covered only by the chain itself
until the next anchor (at most a day). Rekor proves when a checkpoint was recorded, not
that the log was honest before it was first anchored. Artifacts expire after 90 days;
the Rekor entries do not.

## CycloneDX SBOM

`GET /api/v1/scans/{id}/sbom` (scope `scan:read`, also a download link on the scan page)
returns the scan as CycloneDX 1.6 JSON
([`sbom.py`](../apps/api/src/packsentinel_api/sbom.py)):

- one component per registry package, with its package URL, `scope: excluded` for
  development dependencies, and the SHA-512 of the tarball PackSentinel downloaded and
  verified (absent until fetched);
- the verdict, reason, score and install chain as `packsentinel:*` properties;
- versions named in an OSV malicious-package advisory under `vulnerabilities`.

There is no `dependencies` section: the scan keeps one shortest chain per package, not
every edge, and a partial graph would read as complete. The output is checked by unit
tests, not yet against the official CycloneDX JSON schema.

## Sigstore provenance verification

npm's `dist.attestations` field only says a provenance bundle exists. PackSentinel checks
the evidence itself when it ingests a version that has one
([`provenance.py`](../apps/worker/src/packsentinel_worker/provenance.py)):

1. **Cryptography** in [`verify.mjs`](../apps/worker/provenance-js/verify.mjs) with
   sigstore-js, the library the npm CLI uses: the certificate chains to Sigstore's Fulcio
   CA, the signing event is in the Rekor transparency log, and the DSSE signature is
   valid, against Sigstore's TUF-distributed trust root.
2. **Identity:** the certificate's OIDC issuer is GitHub Actions or GitLab CI. A stolen
   npm token used from a laptop cannot get such a certificate.
3. **Binding:** the signed in-toto statement names this package and version
   (`pkg:npm/...`) and its SHA-512 equals the tarball PackSentinel downloaded.
4. **Source repository** comes from the certificate's Fulcio extension
   (OID 1.3.6.1.4.1.57264.1.12), not from the statement the build writes itself.

| Result | Meaning | Effect |
|--------|---------|--------|
| verified | all four checks pass | report shows the repository that built it |
| invalid | evidence present but wrong | `meta.provenance_invalid` (+30) |
| unavailable | could not check (Node, trust root or registry down) | no finding |

`meta.provenance_repo_mismatch` (+20) fires when verified provenance names a different
repository than `package.json`, after normalizing the usual forms (`owner/repo`,
`github:`, `git+https://…​.git`, `git@host:…`). Anyone can publish with provenance from
a repository they control, so this catches a lookalike borrowing a popular project's
repository link. Verified provenance earns no score reduction for the same reason.

Why Node: sigstore-python (3.6 and 4.0–4.6, tested) rejects the Rekor `intoto` v0.0.2
entries npm writes for older releases. sigstore-js verifies both those and newer `dsse`
entries. The verifier's ten npm packages are pinned by `package-lock.json`, installed
with `npm ci --ignore-scripts`, and watched by Dependabot. The image grows by the Node
binary and these packages.

Checked: the real `sigstore@3.0.0` bundle verifies end to end (also inside the Docker
image as the non-root user), while a one-bit change to its signature, a different
tarball digest, another version or a non-CI issuer each come back invalid.

## Signed verdicts (attestations)

A finished scan can be downloaded as a signed verdict: an
[in-toto v1 statement](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md)
with the [SLSA Verification Summary](https://slsa.dev/spec/v1.0/verification_summary)
predicate, in a [DSSE](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md)
envelope signed with Ed25519. Anyone with the public key can check it offline, without
trusting the API, its database or the dashboard that relayed it.

- Subjects are the tarballs PackSentinel downloaded and hashed itself, named by package
  URL with their SHA-512; each carries its verdict, score and advisories. Entries without a
  verified hash are left out rather than named by a guessed digest.
- `verificationResult` is `PASSED` when the gate lets the change through (allow or
  warn), `FAILED` otherwise; `verifiedLevels` names the gate verdict. The policy applied is
  pinned by the SHA-256 of its canonical JSON. Pending scans are not signed.
- The signature covers DSSE's pre-authentication encoding, so a payload cannot be
  replayed under another type. The key is derived from `PACKSENTINEL_SIGNING_SEED`, which
  only the API receives.

```bash
packsentinel scan --attestation verdict.json
curl -s "$API/api/v1/attestation/key" | jq -r .public_key_pem > key.pem
packsentinel verify verdict.json --key key.pem --artifact left-pad-1.3.0.tgz
```

`verify` exits 0 when the signature is valid and the verdict passed, 2 when it failed,
and 3 when the signature, the key or a named tarball does not check out. Evidence in
`packages/core/tests/test_attestation.py`: the DSSE spec's PAE example, rejection of an
edited payload, a foreign key and a forged signature, and an independent verification of
the same envelope with Node's built-in Ed25519.

Limits: the key is a long-lived secret on the API host, not a short-lived Sigstore
certificate, and nothing publishes its history, so a stolen seed can sign verdicts until
it is rotated. After a rotation, earlier verdicts verify only against the old public key,
so keep it.
