# 02 · Related Work and Gap Analysis

The point of this page is to be honest about what already exists, so the project's
contribution is clear and defensible. Every entry should be re-checked before a final
report; tools change quickly. Items marked **(verify)** are from memory and need a
primary source.

## Existing approaches

| Tool / approach | Type | What it does well | What it misses for our problem |
|-----------------|------|-------------------|--------------------------------|
| `npm audit`, Dependabot | Advisory DB match (GitHub Advisory Database) | Known CVEs, zero setup | Nothing until an advisory exists |
| `pip-audit` | Advisory DB match | Known Python CVEs | Same: reactive |
| OSV-Scanner + OSV.dev | Advisory DB match, includes `MAL-` malicious-package entries from OpenSSF | Broad ecosystem coverage, open data | Only reported malware |
| OpenSSF Package Analysis (`ossf/package-analysis`) | Large-scale dynamic analysis of registry uploads | Real sandboxing at scale, feeds the OpenSSF malicious-packages dataset | Research and data infrastructure, not a developer-facing gate with policy, CI and explanations |
| GuardDog (Datadog) | Open-source CLI: Semgrep/YARA rules + metadata heuristics | Good static heuristics, easy to run | No sandbox, no version diff, no service, dashboard or caching across an org |
| Socket, other commercial products | Commercial behavioral analysis | Mature, wide coverage | Closed source and paid; not something students can study, extend or self-host |
| Registry features: npm provenance (Sigstore), PyPI Trusted Publishing and attestations | Supply-chain integrity | Prove *where* a package was built | Do not say whether the code is *malicious*; a hijacked CI can still publish with provenance |
| Install cooldowns (e.g. pnpm `minimumReleaseAge`, **verify version**) | Policy | Simple and effective against fast-takedown malware | Blunt: delays every update and does not explain risk |

## Our contribution

PackSentinel is not a new detection idea in isolation. Its contribution is the combination,
the evaluation, and one under-served signal:

1. **Version-diff ("capability delta") analysis.** Compare a version with its predecessor
   and flag *newly gained* capabilities (new install script, first network access, new
   obfuscated file, new dependency). This targets account-takeover attacks directly and is
   expected to have a lower false-positive rate than scoring the whole package.
2. **Layered pipeline with explainable scoring.** Static, metadata, diff and dynamic
   signals feed one score, and every point of that score maps to a piece of evidence a
   developer can read.
3. **Developer workflow.** Lockfile-aware CI gate, org policy (thresholds, cooldowns,
   allowlists), a shared verdict cache, a dashboard.
4. **Measured results.** Precision/recall against a public labeled dataset with a
   time-based split, compared with baselines (see [11-evaluation-plan.md](11-evaluation-plan.md)).

## Datasets worth knowing (verify access terms)

- **OpenSSF Malicious Packages** (`github.com/ossf/malicious-packages`): OSV-format reports
  of malicious packages. Labels, usually not the code itself.
- **Datadog malicious software packages dataset** (`github.com/DataDog/malicious-software-packages-dataset`):
  samples of real malicious npm/PyPI packages, distributed as encrypted archives.
- **Backstabber's Knife Collection** (Ohm et al., DIMVA 2020): academic dataset of
  malicious packages, available on request to researchers.

Handle samples as live malware: keep them encrypted at rest, open them only inside the
sandbox, never commit them (the repo's `.gitignore` already excludes `/samples/`).

## Questions to answer during the project

- How much does diff analysis reduce false positives compared with whole-package scoring?
- Which signals carry the most weight? (Ablation study.)
- How often do sandbox-aware or time-delayed payloads evade dynamic analysis?
