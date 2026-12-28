# 07 · Detection Engine and Scoring

This is the technical core of the project. Each signal below becomes one or more rules
with an ID, a weight, a rationale and test fixtures.

## Signal families

### Static signals (package contents)

Implemented in M3 (`packages/rules`). Weights are starting values, to be tuned on the
validation set (doc 11).

| Rule ID | Sev. | Weight | What it detects | Why it matters |
|---------|------|-------:|-----------------|----------------|
| `static.install_script` | medium | 15 | `preinstall` / `install` / `postinstall` script (confidence 0.3 for known build tools such as `node-gyp rebuild`) | Code runs automatically at install time; most npm malware uses this |
| `static.install_script_payload` | high | 25 | The install script (or inline `node -e`) has network, process, env-harvesting or eval capabilities | The combination rule: install-time code that can reach out |
| `static.child_process` | medium | 8 | `require("child_process")` / `node:child_process` | Spawning shells from a library is rare and powerful |
| `static.eval_dynamic` | high | 12 | `eval` on non-literals, `new Function`, `vm.runIn*`, `vm.Script` (JS files only) | Common way to run hidden payloads |
| `static.high_entropy_blob` | medium | 12 | A 200+ character token with Shannon entropy ≥ 5 bits/char | Packed or encrypted payloads |
| `static.encoded_string_run` | medium | 12 | 24+ consecutive `\x..` / `\u00..` escapes, or `String.fromCharCode` with 20+ codes | Strings hidden from reviewers and scanners |
| `static.obfuscator_signature` | high | 20 | 15+ `_0x…` identifiers in one file (javascript-obfuscator output) | Rare in legitimate source |
| `static.sensitive_paths` | high | 20 | `.ssh`, SSH keys, `.npmrc`, `.pypirc`, `.aws/credentials`, Docker/kube configs, browser profiles, wallet paths | Credential theft |
| `static.env_harvest` | high | 25 | `JSON.stringify(process.env)`, or walking every env key in a file that also does network I/O | Token theft from CI |
| `static.exfil_endpoint` | high | 25 | Discord webhooks, Telegram bot API, raw paste sites, request bins, tunnels and OAST domains | Known exfiltration channels |
| `static.raw_ip_network` | medium | 12 | URLs or connections to hard-coded public IPv4 addresses | No DNS name to block or attribute |
| `static.binary_dropper` | high | 15 | Download + `chmod +x` / `0o755` + execute in one file | Second-stage malware |
| `static.minified_in_src` | low | 3 | A 3,000+ character line outside `dist/`, `build/`, `*.min.js` in a package of ≤ 20 code files | Hides intent from reviewers |
| `static.unsafe_archive` | critical | 70 | The tarball is refused by the safe extractor (traversal, links, bombs) | npm's own tooling never produces such archives |

Implementation (ADR 0008): a small built-in engine instead of Semgrep/YARA. Pattern rules
are YAML files (regexes, line exclusions, per-file minimum match counts, file-type limits);
rules that need logic (entropy, `package.json` parsing, co-occurrence) are Python
functions. Every rule has positive and negative fixtures that CI runs, each pattern is
timed against adversarial input, a rule reports at most 20 findings, and a crashing rule
produces an `info` note instead of aborting the analysis. `static.unsafe_archive` is
emitted by the worker, not by a rule. The ruleset hash covers the engine version, every
YAML file and the Python rule module, so any rule change triggers re-analysis.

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

- Each rule has a weight (0–70) and findings have a confidence (0–1).
- **Each rule counts once**, at its strongest finding: forty `eval` calls are not forty
  times worse than one. Breadth across rules is what raises the score.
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

## M3 spot check (not an evaluation)

Six well-known packages were analyzed end to end while building M3. This only checks for
obvious false positives; the real measurement is doc 11.

| Package | Verdict | Score | Why |
|---------|---------|------:|-----|
| left-pad 1.3.0, express 4.21.2, lodash 4.17.21, axios 1.7.9 | allow | 0 | no findings |
| node-gyp 10.2.0 | allow | 8 | uses `child_process` (expected for a build tool) |
| esbuild 0.24.0 | warn | 48 | `postinstall` downloads and runs a platform binary |

Two false positives found this way were fixed: copying `{ ...process.env }` for a child
process was counted as harvesting (esbuild), and Python build helpers that call `eval`
were scanned with JavaScript patterns (node-gyp). esbuild still warns, which is accurate:
its install script really does fetch and execute a binary. Metadata and diff signals (M4)
are meant to separate that long-standing behavior from a new one.

## Known limitations (to state openly in the report)

- **Evasion of dynamic analysis**: payloads that sleep, check for sandboxes, or trigger
  only on specific hosts or dates.
- **Benign-but-scary packages**: native build tools (`node-gyp`), telemetry, installers
  that download binaries (e.g. browser drivers) look like droppers. Mitigate with diff
  signals, allowlists and dampeners, and measure the false-positive rate honestly.
- **Static analysis of heavily obfuscated code** has limits; it flags obfuscation itself
  rather than understanding the payload.
