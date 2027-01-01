# Evaluation harness

Measures PackSentinel against the plan in [docs/11](../docs/11-evaluation-plan.md).
Results: [REPORT.md](REPORT.md). Data sources: [DATASETS.md](DATASETS.md).

```bash
uv run packsentinel-eval fetch     # download the frozen popular set (~180 MB, cached in ~/.cache)
uv run packsentinel-eval run       # score offline with the frozen ruleset
uv run packsentinel-eval guarddog  # GuardDog baseline in Docker, offline (datasets/guarddog-benign.json)
uv run packsentinel-eval report    # regenerate REPORT.md
```

`run` refuses a ruleset other than the one in `datasets/ruleset.lock`. After a rule
change, pass `--allow-unfrozen`: the report then says the numbers are exploratory.
Reasons for each false positive or negative go in `failure-notes.yaml`; caveats in
`report-context.yaml`. Never edit `REPORT.md` by hand.

## Real malware (isolated host only)

Real malicious packages are never downloaded or opened on a workstation. On the
disposable Linux sandbox host, place unpacked `.tgz` samples and a `manifest.json` (format
in `src/packsentinel_eval/external.py`) in a directory, then:

```bash
PACKSENTINEL_EVAL_ISOLATED_HOST=1 uv run packsentinel-eval run --external /path/to/samples
```

The loader refuses to start anywhere else. Samples are only read by the static, metadata
and diff rules, never executed. Delete them after the run.
