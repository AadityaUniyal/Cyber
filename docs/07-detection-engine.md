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
| `static.encoded_string_run` | medium | 12 | 24+ consecutive `\x..` / `\u00..` escapes, or `String.fromCharCode` with 20+ codes; decoded first: ASCII text counts fully, binary data at confidence 0.5, a run of only non-ASCII letters (a code-page table) not at all | Strings hidden from reviewers and scanners |
| `static.obfuscator_signature` | high | 20 | 15+ `_0x…` identifiers in one file (javascript-obfuscator output) | Rare in legitimate source |
| `static.sensitive_paths` | high | 20 | `.ssh`, SSH keys, `.npmrc`, `.pypirc`, `.aws/credentials`, Docker/kube configs, browser profiles, wallet paths | Credential theft |
| `static.env_harvest` | high | 25 | `JSON.stringify(process.env)`, or walking every env key in a file that also does network I/O (in a file over 32 KB, I/O more than 4 KB away counts at confidence 0.3) | Token theft from CI |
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

Implemented in M4 (`meta_rules.py`, `typosquat.py`). Ages are measured at **publish time**,
not analysis time, so re-analyzing the same version gives the same answer.

| Rule ID | Sev. | Weight | What it detects |
|---------|------|-------:|-----------------|
| `meta.new_package` | low | 8 | Version published within 7 days of the package's first release |
| `meta.typosquat` | high | 20 (×0.7) | Name one edit/adjacent swap from a popular package, or equal to one apart from separators, a `node-` prefix or a `js` suffix (`crossenv` ~ `cross-env`) |
| `meta.maintainer_change` | high | 20 | Someone who did not maintain the previous release can publish. Full replacement ×1.0, an added co-maintainer ×0.6; removals alone are ignored |
| `meta.provenance_dropped` | high | 25 | Previous release had npm provenance, this one does not (stolen tokens cannot produce it) |
| `meta.version_jump` | medium | 15 | Major version leaps by ≥ 10, or a first release starts at ≥ 90.0.0 (dependency confusion) |
| `meta.no_repository` | low | 5 | `package.json` names no source repository |
| `meta.established_package` | info | **−15** | Dampener, see Scoring |

Not implemented, with reasons: `meta.fresh_version` depends on *when* you ask, so it
belongs in the CI policy as a cooldown, not in a cached analysis (implemented in M6 as
`min_release_age_hours`, which holds younger releases at warn at least); `meta.readme_mismatch`
needs a corpus of popular READMEs and is deferred. Scope confusion (`@someone/react`) is
deliberately not flagged: scopes are owned, and every scoped fork would match.

The typosquat list (`data/popular/npm.txt`) is a **hand-curated seed of ~100 well-known
names, not a download-ranked top-N**. Recall is limited to those names; replacing it with a
ranked list is part of the evaluation milestone (M8).

### Diff signals (this version vs. the previous one)

Implemented in M4 (`diff_rules.py`). The previous release is fetched inside the ingest
task, before analysis is queued, and the static rules run on **both** versions. Each
version's capabilities are derived from which static rules fired, plus a general
"network access" capability. A capability that appears for the first time is a much
stronger signal than the same capability that has always been there. If the previous
release is missing or unreadable, diff rules stay silent and `baseline_version` is null.

| Rule ID | Sev. | Weight | What it detects |
|---------|------|-------:|-----------------|
| `diff.new_capability` | high | 25 | First appearance of network access, process execution, env harvesting, credential paths, exfiltration endpoints, raw-IP networking, dynamic code or a dropper |
| `diff.new_install_script` | high | 20 | Install hook added, or its command changed |
| `diff.new_obfuscated_file` | high | 15 | A file with obfuscation findings that had none in the previous release |
| `diff.new_dependency` | low | 5 | Runtime dependency added (the dependency is analyzed on its own) |
| `diff.size_anomaly` | medium | 8 | Patch release > 3× larger and ≥ 100 kB bigger than the previous one |

### Dynamic signals (sandbox behavior)

The sandbox (ADR 0004) unpacks the tarball into `node_modules`, runs the package's own
`preinstall`, `install` and `postinstall` scripts, then `require`s it, all under
`strace -f -e trace=execve,open,openat,connect`. It does not run `npm install`, so npm
itself never touches the network. Fake but realistic credentials (honeytokens) are
planted as environment variables and files (`~/.npmrc`, `~/.aws/credentials`); fresh
values are generated for every run, never stored in the repository. The only peer on the
run's network is a sinkhole that answers every DNS query with its own address and logs
every connection and payload on ports 80, 443, 8080 and 8443 (TLS on 443 and 8443).

| Rule ID | Severity | Weight | What it detects |
|---------|----------|--------|-----------------|
| `dyn.honeytoken_exfil` | critical | 70 | A planted token value reaches the sinkhole: raw, URL-encoded, base64, base64url, hex, or inside a DNS name |
| `dyn.persistence` | critical | 40 | Writes to shell rc files, cron, systemd user units, autostart |
| `dyn.honeytoken_access` | high | 30 | Read of a planted credential file |
| `dyn.network_egress` | high | 20 | Any DNS query, connection or payload during install or import |
| `dyn.process_spawn` | medium | 15 | A binary outside the expected toolchain (node, npm, sh, compilers for native builds) is executed |
| `dyn.file_write_outside` | medium | 10 | Writes outside the package directory, `/tmp` and the npm cache |

Honeytokens make detection precise: legitimate packages have no reason to read and send a
fake AWS key, so `dyn.honeytoken_exfil` alone reaches the block threshold. Evidence shows
which token leaked and where, with the value redacted.

**When it runs.** Dynamic analysis is expensive, so it is policy-driven: it is queued
after static analysis when the version has an install script or its static score is at
least 40 (warn), and only when `PACKSENTINEL_SANDBOX_ENABLED` is set. Its findings replace
any earlier dynamic findings for that analysis and the score is recomputed. If no safe
runtime is available (`dynamic_status = unavailable`) or the run fails (`error`), the
static verdict stands and the report says behavior was not checked; a scan treats the
item as pending while the run is queued.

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
- **Dampeners** subtract weight for strong trust signals, *when nothing risky changed*.
  Implemented: `meta.established_package` (−15) applies when the package was at least a
  year old at publish time, a previous release was compared, and none of the change
  signals fired (maintainer change, provenance dropped, version jump, or any `diff.*`
  except `new_dependency`). The score never goes below 0.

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

## M4 spot check (not an evaluation)

The same packages, re-analyzed with metadata and diff signals (each compared with its
previous release):

| Package | M3 | M4 | What changed |
|---------|----|----|--------------|
| left-pad, lodash, axios, node-gyp | allow | allow, 0 | established-package dampener |
| esbuild 0.24.0 | warn, 48 | allow, 33 | installer behavior unchanged since 0.23.1; dampened |
| express 4.21.2 | allow, 0 | allow, 12 | `meta.maintainer_change` ×0.6: a co-maintainer joined a 7-person team |
| crossenv 0.0.2-security | n/a | allow, 34 | `meta.typosquat` (~ `cross-env`) and `meta.maintainer_change` (npm took the name over) |

The crossenv entry is npm's harmless security placeholder for a removed typosquat; the
original malicious versions were not fetched. It shows both rules firing on real registry
data. The express case is a known false-positive source: large teams add maintainers
routinely. Whether to discount additions to big teams is a tuning question for the
validation set (M8), not something to fix by eye.

The hijack scenario in `tests/test_analysis.py` (an established package whose patch
release gains an install hook that serializes `process.env` and posts it, published by a
new maintainer without provenance) scores **block**, which was the M4 exit criterion.

## Known limitations (to state openly in the report)

- **Evasion of dynamic analysis**: payloads that sleep, check for sandboxes, or trigger
  only on specific hosts or dates.
- **Benign-but-scary packages**: native build tools (`node-gyp`), telemetry, installers
  that download binaries (e.g. browser drivers) look like droppers. Mitigate with diff
  signals, allowlists and dampeners, and measure the false-positive rate honestly.
- **Static analysis of heavily obfuscated code** has limits; it flags obfuscation itself
  rather than understanding the payload.
- **Hijacks that reuse existing capabilities**: a payload injected into a package that
  already used the network and `child_process` adds no *new* capability, may earn the
  established-package dampener, and then depends on the static rules alone (env
  harvesting, exfiltration endpoints, obfuscation) to be caught.
- **Maintainer signals on large teams** (see the express case above).
