"""Write eval/REPORT.md from scored results. Numbers only come from the results file;
the human-written parts are the failure notes (one reason per false positive/negative)."""

from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import yaml

from packsentinel_core.domain import DEFAULT_BLOCK_THRESHOLD, DEFAULT_WARN_THRESHOLD
from packsentinel_eval import guarddog
from packsentinel_eval.harness import Result
from packsentinel_eval.metrics import (
    Confusion,
    Predict,
    at_threshold,
    bootstrap_ci,
    confusion,
    percentile,
    pr_curve,
    systems,
)
from packsentinel_eval.osv_lag import summarize
from packsentinel_eval.samples import Label


def pct(value: float | None) -> str:
    return "n/a" if value is None else f"{100 * value:.1f}%"


def ci(interval: tuple[float, float] | None) -> str:
    return "" if interval is None else f" ({pct(interval[0])} to {pct(interval[1])})"


def _recall(c: Confusion) -> float | None:
    return c.recall


def _fpr(c: Confusion) -> float | None:
    return c.fpr


def top_rules(result: Result, n: int = 3) -> str:
    ranked = sorted(result.contributions.items(), key=lambda kv: -abs(kv[1]))[:n]
    return ", ".join(f"`{rule}` {points:+g}" for rule, points in ranked) or "none"


def load_notes(path: Path | None) -> dict[str, dict[str, str]]:
    if path is None or not path.exists():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return {str(k): dict(v) for k, v in data.items()}


def _system_rows(results: Sequence[Result]) -> list[str]:
    # Without positives, precision is 0 or undefined by construction: not worth printing.
    has_positives = any(r.label is Label.MALICIOUS for r in results)
    rows = [
        "| System | Level | Precision | Recall (95% CI) | FPR (95% CI) | F1 |",
        "|---|---|---|---|---|---|",
    ]
    for system in systems():
        levels: list[tuple[str, Predict]] = [("warn", system.warn), ("block", system.block)]
        for level, predict in levels:
            c = confusion(results, predict)
            rows.append(
                f"| {system.name} | {level} | {pct(c.precision if has_positives else None)}"
                f" | {pct(c.recall)}"
                f"{ci(bootstrap_ci(results, predict, _recall))} | {pct(c.fpr)}"
                f"{ci(bootstrap_ci(results, predict, _fpr))} | {pct(c.f1)} |"
            )
    return rows


def _failure_rows(
    items: Sequence[Result], notes: dict[str, dict[str, str]]
) -> tuple[list[str], Counter[str]]:
    rows = ["| Sample | Score | Top rules | Category | Reason |", "|---|---|---|---|---|"]
    categories: Counter[str] = Counter()
    for r in sorted(items, key=lambda r: (-r.score, r.id)):
        note = notes.get(r.id, {})
        category = note.get("category", "not reviewed")
        categories[category] += 1
        rows.append(
            f"| `{r.id}` | {r.score} | {top_rules(r)} | {category} | {note.get('reason', '')} |"
        )
    return rows, categories


def _counter_rows(counter: Counter[str], header: str) -> list[str]:
    rows = [f"| {header} | Count |", "|---|---|"]
    rows += [f"| {key} | {count} |" for key, count in counter.most_common()]
    return rows


def _hours(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value:.1f} h" if value < 48 else f"{value / 24:.1f} days"


def _osv_lag_section(data: dict[str, Any] | None) -> list[str]:
    if not data:
        return []
    listed = summarize({**data, "samples": [r for r in data["samples"] if r["versions"]]})
    every = summarize(data)
    window = " to ".join(d[:10] for d in data["window"])
    out = [
        "## Advisory lag: what an advisory-based scanner misses (baseline)",
        "",
        f"A random sample of {len(data['samples'])} of the {data['population']} OSV `MAL-` "
        f"advisories for npm first reported between {window} (seed {data['seed']}). Lag is "
        "the time from the first affected version on npm (registry `time` field) to the "
        "earliest report in the advisory. Until then, `npm audit` and OSV-Scanner pass the "
        "package. Metadata only; no malicious code was downloaded.",
        "",
        "When an advisory lists no versions, the clock starts at the package's first "
        "release, which overstates the lag for a long-lived package that turned malicious "
        "later. The first column, advisories that list their versions, is the better "
        "estimate; the second includes everything and is an upper bound.",
        "",
        f"Excluded: {every.unresolved} with no publish time on the registry (package gone or "
        f"without version times), {every.negative} reported before the first affected version.",
        "",
        "| Statistic | Versions listed | All advisories |",
        "|---|---|---|",
        f"| measured | {listed.measured} | {every.measured} |",
    ]
    for label, q in (("median", 50), ("75th percentile", 75), ("90th percentile", 90)):
        out.append(
            f"| {label} | {_hours(percentile(listed.hours, q))} "
            f"| {_hours(percentile(every.hours, q))} |"
        )
    for label, hours in (
        ("reported within 1 hour", 1),
        ("within 1 day", 24),
        ("within 7 days", 168),
        ("within 30 days", 720),
    ):
        out.append(
            f"| {label} | {pct(listed.share_within(hours))} | {pct(every.share_within(hours))} |"
        )
    return [*out, ""]


def _guarddog_section(data: dict[str, Any] | None, results: Sequence[Result]) -> list[str]:
    if not data:
        return []
    g = guarddog.summarize(data)
    scanned = {s["id"] for s in data["samples"] if "issues" in s}
    ours = [r for r in results if r.id in scanned and r.label is Label.BENIGN and not r.error]
    n = len(ours)
    warn, block = DEFAULT_WARN_THRESHOLD, DEFAULT_BLOCK_THRESHOLD

    def row(name: str, flagged: int, total: int, secs: list[float]) -> str:
        p50, p95 = percentile(secs, 50), percentile(secs, 95)
        return (
            f"| {name} | {flagged} of {total} | {pct(flagged / total if total else None)} "
            f"| {p50 or 0:.3f} s | {p95 or 0:.3f} s |"
        )

    secs = sorted(r.seconds for r in ours)
    return [
        "## Comparison with GuardDog (baseline)",
        "",
        f"[GuardDog](https://github.com/DataDog/guarddog) {data['version']} (`{data['image']}`), "
        "run offline on the same cached tarballs of the popular set. Benign packages only, "
        "so this compares false positives and speed, not recall. Local scans get no registry "
        "metadata, so GuardDog's metadata rules did not run; only its source rules did. "
        "GuardDog time is one `guarddog npm scan` process per package inside its container; "
        "PackSentinel time is the rule run for the release plus its baseline. Neither "
        "includes download. "
        f"GuardDog could not scan {g.errors} package(s); they are left out of both rows.",
        "",
        "GuardDog 3 splits its rules into `capability-*` (what the code can do, such as spawn "
        "a process) and `threat-*` (patterns it treats as malicious), and gives each package "
        "a risk label. Each reading is shown.",
        "",
        "| System | Benign flagged | FPR | p50 per package | p95 per package |",
        "|---|---|---|---|---|",
        row(f"PackSentinel, warn (score {warn}+)", sum(r.score >= warn for r in ours), n, secs),
        row(f"PackSentinel, block (score {block}+)", sum(r.score >= block for r in ours), n, secs),
        row("GuardDog, any finding", g.any_issue, g.scanned, g.seconds),
        row("GuardDog, any `threat-*` rule", g.threat, g.scanned, g.seconds),
        row("GuardDog, risk label above none", g.risk_flagged, g.scanned, g.seconds),
        "",
        "GuardDog rules that matched most often on these benign packages:",
        "",
        *_counter_rows(Counter(dict(g.rules.most_common(10))), "Rule"),
        "",
    ]


def render(results: Sequence[Result], run: dict[str, Any], notes: dict[str, dict[str, str]]) -> str:
    malicious = [r for r in results if r.label is Label.MALICIOUS]
    benign = [r for r in results if r.label is Label.BENIGN]
    errors = [r for r in results if r.error]
    by_source = Counter(f"{r.source} ({r.label.value})" for r in results)
    warn, block = DEFAULT_WARN_THRESHOLD, DEFAULT_BLOCK_THRESHOLD
    frozen = run.get("frozen_ruleset")
    frozen_line = (
        f"matches the frozen ruleset `{frozen}`"
        if frozen and frozen == run["ruleset_hash"]
        else "**does not match a frozen ruleset: exploratory numbers only**"
    )

    out: list[str] = [
        "# PackSentinel evaluation report",
        "",
        "<!-- Generated by `packsentinel-eval report`. Edit eval/failure-notes.yaml, "
        "not this file. -->",
        "",
        f"- Generated: {run['generated_at']}",
        f"- Engine `{run['engine_version']}`, ruleset `{run['ruleset_hash']}` ({frozen_line})",
        f"- Popular set frozen at {run.get('popular_frozen_at', 'n/a')} from "
        f"{run.get('popular_source', 'n/a')}",
        f"- Thresholds: warn at {warn}, block at {block}",
        "",
        "## Read this first",
        "",
        *[f"- {line}" for line in run.get("caveats", [])],
        "",
        "## Data",
        "",
        *_counter_rows(by_source, "Set"),
        "",
        f"Samples that failed to score: {len(errors)}"
        + (": " + ", ".join(f"`{r.id}` ({r.error})" for r in errors) if errors else "."),
        "",
        "## Detection (RQ1, RQ2, RQ3, RQ4)",
        "",
        "Positive means flagged at that level. Intervals are 95% bootstrap intervals over "
        "groups (2,000 resamples, seed 0). Ablations remove a family's points from the "
        "recorded score after the fact; they do not re-run the rules.",
        "",
        *_system_rows(results),
        "",
        "### Score threshold sweep (PackSentinel)",
        "",
        "| Threshold | Precision | Recall | FPR | Flagged benign |",
        "|---|---|---|---|---|",
    ]
    for t, c in pr_curve(results, range(10, 100, 10)):
        precision = c.precision if malicious else None
        out.append(f"| {t} | {pct(precision)} | {pct(c.recall)} | {pct(c.fpr)} | {c.fp} |")

    patterns: dict[str, list[Result]] = {}
    for r in malicious:
        patterns.setdefault(r.pattern or "unlabelled", []).append(r)
    out += (
        []
        if not malicious
        else [
            "",
            "### Malicious samples by attack pattern",
            "",
            "| Pattern | Cases | Blocked | Warned (not blocked) | Allowed |",
            "|---|---|---|---|---|",
        ]
    )
    for pattern, items in sorted(patterns.items()):
        blocked = sum(r.score >= block for r in items)
        warned = sum(warn <= r.score < block for r in items)
        out.append(
            f"| {pattern} | {len(items)} | {blocked} | {warned} | {len(items) - blocked - warned} |"
        )

    fired_benign = Counter(rule for r in benign for rule, p in r.contributions.items() if p > 0)
    out += [
        "",
        "### Rules that add points on benign packages",
        "",
        "Each rule counted once per package. Rules that fire often here are the main "
        "sources of false-positive pressure.",
        "",
        *_counter_rows(Counter(dict(fired_benign.most_common(15))), "Rule"),
        "",
        "## Latency (RQ5)",
        "",
        "Wall time of the rule run for one release plus its baseline, on the machine that "
        "produced this report, excluding download. Cached API lookups and the sandbox are "
        "not measured here.",
        "",
        "| Set | p50 | p95 | max |",
        "|---|---|---|---|",
    ]
    for source in sorted({r.source for r in results}):
        secs = sorted(r.seconds for r in results if r.source == source)
        p50, p95 = percentile(secs, 50), percentile(secs, 95)
        out.append(f"| {source} | {p50 or 0:.3f} s | {p95 or 0:.3f} s | {secs[-1]:.3f} s |")

    fps = [r for r in benign if at_threshold(warn)(r)]
    fns = [r for r in malicious if not at_threshold(block)(r)]
    fp_rows, fp_categories = _failure_rows(fps, notes)
    fn_rows, fn_categories = _failure_rows(fns, notes)
    out += [
        "",
        "## Failure analysis",
        "",
        f"### Benign packages flagged at warn or above ({len(fps)})",
        "",
        *fp_rows,
        "",
        *_counter_rows(fp_categories, "Category"),
        "",
        *(
            [
                f"### Malicious samples not blocked ({len(fns)})",
                "",
                *fn_rows,
                "",
                *_counter_rows(fn_categories, "Category"),
                "",
            ]
            if malicious
            else []
        ),
        *_guarddog_section(run.get("guarddog"), results),
        *_osv_lag_section(run.get("osv_lag")),
        "## Not measured in this run",
        "",
        *[f"- {line}" for line in run.get("not_measured", [])],
        "",
    ]
    return "\n".join(out)


def write_report(
    results: Sequence[Result],
    run: dict[str, Any],
    notes: dict[str, dict[str, str]],
    path: Path,
    render_fn: Callable[..., str] = render,
) -> None:
    path.write_text(render_fn(results, run, notes), encoding="utf-8", newline="\n")
