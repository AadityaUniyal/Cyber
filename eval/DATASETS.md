# Evaluation datasets

Exact sources, so every number in [REPORT.md](REPORT.md) can be reproduced (docs/11).

| Set | Source | Frozen | Size | In the repo |
|-----|--------|--------|------|-------------|
| Popular benign | `npm-high-impact@1.14.0` (MIT, published 2026-12-07), `topDownload`, first 500 names in order | 2026-12-28, `datasets/popular.json` | 500 latest releases, 496 with the release before them | manifest only (versions, integrity hashes, publish times, maintainer names); tarballs are cached outside the repo |
| Malicious (real) | not run yet: needs the isolated sandbox host | | | never: samples are not committed |
| Synthetic malicious | none | | | |
| OSV advisory lag | OSV npm export (`npm/all.zip`, downloaded 2026-12-29), 1,000 of the 16,742 `MAL-` advisories first reported 2026-01-01 to 2026-12-28, seed 0; publish times from the npm registry | 2026-12-29, `datasets/osv-mal-lag.json` | 1,000 advisories | advisory IDs, package names, versions, both timestamps; no package code |
| GuardDog baseline | GuardDog 3.2.0, official image `ghcr.io/datadog/guarddog` (digest in the file), run offline on the cached popular-set tarballs | 2027-01-01, `datasets/guarddog-benign.json` | 500 releases | per release: matched rule names, risk label, scan time; no code excerpts |

Typosquat targets (`packages/rules/.../data/popular/npm.txt`) come from the same
`npm-high-impact@1.14.0` release: the first 1,000 of `topDownload` and of `topDependent`.

Ruleset frozen for these results: `datasets/ruleset.lock`, git tag `ruleset-v1.0`.
