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
Limit: someone with write access to the database can rebuild the chain from the entry
they changed. Record the printed head somewhere they cannot write (a CI log, a ticket);
a rebuilt chain will not match it. Entries written before this feature are reported as
older and unchained, not hashed after the fact.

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

## Not shipped: Sigstore provenance verification

The goal was to verify npm provenance cryptographically instead of trusting the
registry's "has provenance" flag: certificate chain to Fulcio, Rekor log entry, DSSE
signature, a CI identity, and the signed SHA-512 equal to the downloaded tarball.
Tested against real bundles (`sigstore@3.0.0`, `@sigstore/bundle@3.0.0`), no
sigstore-python release could verify them: npm records its attestations as Rekor
`intoto` v0.0.2 entries, which 3.6 rejects when loading the bundle and 4.0–4.6 reject
at the time check. Shipping it would have marked every legitimate package with
provenance as invalid, so the registry flag is still what `meta.provenance_dropped`
uses.
