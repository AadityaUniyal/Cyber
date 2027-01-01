# 11 · Evaluation Plan

A detection tool is only as good as its measured precision and recall. This plan is
written **before** the rules, so the results cannot be quietly tuned to look good.

> **Status (M8, 2026-12-28):** harness in [eval/](../eval/), ruleset frozen as
> `ruleset-v1.0`. Measured so far: false positives on the 500 most downloaded npm
> packages (RQ2), ablations on that set (RQ4) and rule-run latency (RQ5); see
> [eval/REPORT.md](../eval/REPORT.md). Recall on real malware (RQ1, RQ3) waits for the
> isolated sandbox host. The advisory baseline is measured as advisory lag: half of
> sampled 2026 npm malware with listed versions stayed unreported for over 2 days. On the
> same 500 releases, GuardDog 3.2.0's `threat-*` rules flagged 18 (3.6%) against
> PackSentinel's 2 at warn and 0 at block (2027-01-01). The random benign set is not done yet.

## Research questions

- **RQ1** How well does PackSentinel detect real malicious npm packages it has never seen?
- **RQ2** How many legitimate packages does it wrongly block?
- **RQ3** Does version-diff analysis lower false positives compared with whole-package scoring?
- **RQ4** Which signal families contribute most? (ablation)
- **RQ5** How fast is it (cached and fresh)?

## Datasets

| Set | Source | Label | Use |
|-----|--------|-------|-----|
| Malicious | Datadog malicious-software-packages-dataset (npm), Backstabber's Knife Collection if access is granted | malicious | positives |
| Malicious (labels only) | OpenSSF malicious-packages / OSV `MAL-` | malicious | cross-check, alerts |
| Popular benign | Top 1,000 npm packages by downloads, latest version | benign (assumed) | false-positive rate |
| Random benign | Random sample of 1,000 recently published npm versions not in any `MAL-` list after 30 days | benign (probable) | realistic false-positive rate |
| Hijack pairs | Malicious version + its previous clean version, where both are available | malicious update | RQ3 |

Record the exact dataset versions (commit hashes, download dates) in `eval/DATASETS.md`.

## Avoiding leakage and self-deception

- **Time-based split.** Rules are written and tuned using samples published **before** a
  cut-off date (validation set). Final numbers are reported on samples published **after**
  it (test set). This mimics reality: the tool meets malware it has never seen.
- **Deduplicate.** Malware campaigns publish many near-identical packages. Group samples by
  content hash and campaign; keep a group entirely on one side of the split, otherwise
  recall will be inflated.
- **Freeze before testing.** Tag the rule set (`ruleset-v1.0`) before running the test set
  once. Any later change produces a new version and a new, clearly labeled result.
- **Label noise.** "Benign" sets may contain undiscovered malware. Manually review every
  benign package that gets blocked, and report how many turned out to be really malicious.

## Metrics

- Precision, recall, F1 and false-positive rate at the `warn` and `block` thresholds.
- Precision-recall curve over the score (more informative than ROC with class imbalance).
- Per-family ablation: remove static / meta / diff / dynamic and re-measure.
- Latency: p50 / p95 for cached lookup, fresh static pipeline, dynamic analysis.
- Cost: average CPU-seconds per package with and without dynamic analysis.

Report 95% confidence intervals (bootstrap) for recall and FPR; with a few hundred samples,
small differences are not meaningful.

## Baselines

| Baseline | Expectation |
|----------|-------------|
| `npm audit` / OSV-Scanner at the package's publish time | ~0 recall on fresh malware: this is the motivation, so measure it rather than assume it |
| GuardDog (npm mode) | Strong open-source heuristic baseline |
| Install-script-only rule ("block anything with `postinstall`") | Naive baseline: high recall, high FPR |
| PackSentinel without diff analysis | Isolates the contribution of RQ3 |

## Failure analysis

For every false negative and false positive in the test set, record: package, score,
which rules fired, and a one-line reason. Group them into categories (sandbox evasion,
legit dropper, obfuscated benign bundle…). This table is often the most valuable part of
the final report.

## Safety

Malicious samples are handled only on the isolated sandbox host (see
[10-threat-model.md](10-threat-model.md)), stored encrypted, never committed, and deleted
after the evaluation.
