# 07 · Detection Engine and Scoring

This is the technical core of the project. Each signal below becomes one or more rules
with an ID, a weight, a rationale and test fixtures.

## Signal families

### Static signals (package contents)

| Rule ID | What it detects | Why it matters |
|---------|-----------------|----------------|
| `static.install_script` | `preinstall` / `install` / `postinstall` in `package.json` | Code runs automatically at install time; most npm malware uses this |
| `static.child_process` | `child_process.exec/spawn`, `execSync` | Spawning shells from a library is rare and powerful |
| `static.eval_dynamic` | `eval`, `new Function`, `vm.runIn*` on non-literal input | Common way to run hidden payloads |
| `static.obfuscation_entropy` | High-entropy strings, long base64/hex blobs, `\x` escape runs | Payload hiding |
| `static.obfuscator_signature` | Patterns from common JS obfuscators (`_0x` identifiers) | Rare in legitimate source |
| `static.sensitive_paths` | Reads of `~/.ssh`, `~/.npmrc`, `~/.aws`, browser profile, wallet paths | Credential theft |
| `static.env_harvest` | Serializing all of `process.env` and sending it out | Token theft from CI |
| `static.raw_ip_network` | HTTP/DNS to hard-coded IPs, paste sites, webhook/Discord/Telegram URLs | Exfiltration channels |
| `static.binary_dropper` | Downloads a file then makes it executable / runs it | Second-stage malware |
| `static.minified_in_src` | Minified or bundled code outside `dist/` in a small package | Hides intent from reviewers |

Implementation: Semgrep rules for code patterns, YARA for byte/string patterns, and small
Python checks for entropy and `package.json` structure.

### Metadata signals (registry information)

| Rule ID | What it detects |
|---------|-----------------|
| `meta.new_package` | Package first published < 7 days ago |
| `meta.fresh_version` | Version published < 24 hours ago (feeds the cooldown policy) |
| `meta.maintainer_change` | Maintainer set changed between this version and the previous one |
| `meta.typosquat` | Name within a small edit / keyboard distance of a top-N package, or a known squatting pattern (`-js`, scope confusion, character swap) |
| `meta.no_repository` | No source repository, or repository URL does not match the package name |
| `meta.version_jump` | Unusual version jump (e.g. 1.2.3 → 99.0.0, typical of dependency confusion) |
| `meta.provenance_missing` | Previous versions had npm provenance, this one does not |
| `meta.readme_mismatch` | README copied from a different, popular package |

### Diff signals (this version vs. the previous one)

The diff analyzer runs the static rules on **both** versions and compares the sets of
capabilities. A capability that appears for the first time is a much stronger signal than
the same capability that has always been there.

| Rule ID | What it detects |
|---------|-----------------|
| `diff.new_install_script` | Install script added or changed |
| `diff.new_capability` | First appearance of network, process, filesystem-sensitive or eval capability |
| `diff.new_obfuscated_file` | New high-entropy or obfuscated file |
| `diff.new_dependency` | New dependency, especially one that is itself new or flagged |
| `diff.size_anomaly` | Large unexplained size change in a patch release |

### Dynamic signals (sandbox behavior)

The sandbox runs `npm install <tarball>` and then `node -e "require('<name>')"` with
fake but realistic environment variables (honeytokens) and fake credential files.

| Rule ID | What it detects |
|---------|-----------------|
| `dyn.network_egress` | Any DNS or connection attempt during install (logged by the sinkhole) |
| `dyn.honeytoken_access` | Read of planted fake credentials (`~/.npmrc`, `~/.aws/credentials`) |
| `dyn.honeytoken_exfil` | A planted token value appears in outbound traffic |
| `dyn.process_spawn` | Shell or unexpected binaries spawned (strace `execve`) |
| `dyn.file_write_outside` | Writes outside the package directory and npm cache |
| `dyn.persistence` | Writes to shell rc files, cron, systemd user units |

Honeytokens make detection precise: legitimate packages have no reason to read and send a
fake AWS key, so `dyn.honeytoken_exfil` is close to a certain indicator.

## Scoring

### Version 1: weighted evidence (explainable)

```
score = min(100, Σ weight(rule) × confidence(finding))
```

- Each rule has a weight (0–60) and findings have a confidence (0–1).
- **Combination rules** add weight when signals co-occur, because co-occurrence is what
  separates malware from normal code. Example: `install_script` + `network` + `env_harvest`
  is far more serious than any of them alone.
- **Dampeners** subtract weight for strong trust signals, for example a long-lived package
  with stable maintainers and provenance, *when the diff shows no new capabilities*.

| Score | Verdict | Default action |
|-------|---------|----------------|
| 0–39 | `allow` | pass |
| 40–69 | `warn` | pass with a warning, PR comment |
| 70–100 | `block` | fail CI |

Thresholds are per-project policy; these are defaults to be tuned on the validation set,
**never on the test set**.

### Version 2 (stretch): learned model

Once there is a labeled dataset, train a simple, interpretable model (logistic regression
or gradient-boosted trees) on rule outputs as features. Keep it only if it beats v1 on the
held-out set, and keep per-feature contributions so verdicts stay explainable.

## Known limitations (to state openly in the report)

- **Evasion of dynamic analysis**: payloads that sleep, check for sandboxes, or trigger
  only on specific hosts or dates.
- **Benign-but-scary packages**: native build tools (`node-gyp`), telemetry, installers
  that download binaries (e.g. browser drivers) look like droppers. Mitigate with diff
  signals, allowlists and dampeners, and measure the false-positive rate honestly.
- **Static analysis of heavily obfuscated code** has limits; it flags obfuscation itself
  rather than understanding the payload.
