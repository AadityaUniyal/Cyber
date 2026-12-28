"""Score samples through the production analysis path and record one row per sample."""

import json
import time
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from packsentinel_core.domain import family_of
from packsentinel_eval.samples import Label, Sample
from packsentinel_rules import Ruleset, score_findings
from packsentinel_worker.analyze import baseline_snapshot, evaluate_tarball


@dataclass(frozen=True)
class Result:
    id: str
    label: Label
    source: str
    group: str
    pattern: str
    score: int
    verdict: str
    has_install_script: bool
    has_previous: bool
    seconds: float  # rule run for this release and its baseline, excluding download
    contributions: dict[str, float] = field(default_factory=dict)  # rule id -> points
    error: str | None = None

    def score_without(self, families: Iterable[str]) -> int:
        """Score with every rule of ``families`` removed (post-hoc ablation)."""
        dropped = set(families)
        kept = sum(p for rule, p in self.contributions.items() if family_of(rule) not in dropped)
        return max(0, min(100, round(kept)))

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["label"] = self.label.value
        return data

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> "Result":
        return cls(**{**data, "label": Label(data["label"])})


def score_sample(sample: Sample, ruleset: Ruleset) -> Result:
    started = time.perf_counter()
    try:
        previous = None
        if sample.previous is not None:
            previous = baseline_snapshot(sample.previous.facts, sample.previous.tarball, ruleset)
        findings, _, _ = evaluate_tarball(
            sample.release.facts, sample.release.tarball, previous, ruleset
        )
        score = score_findings(findings)
        value, verdict = score.value, score.verdict.value
        contributions = {k: round(v, 2) for k, v in sorted(score.contributions.items())}
        error = None
    except Exception as exc:  # one broken sample must not stop the run
        value, verdict, contributions, error = 0, "error", {}, exc.__class__.__name__
    return Result(
        id=sample.id,
        label=sample.label,
        source=sample.source,
        group=sample.group,
        pattern=sample.pattern,
        score=value,
        verdict=verdict,
        has_install_script=sample.release.has_install_script,
        has_previous=sample.previous is not None,
        seconds=round(time.perf_counter() - started, 4),
        contributions=contributions,
        error=error,
    )


def run(samples: Iterable[Sample], ruleset: Ruleset) -> Iterator[Result]:
    for sample in samples:
        yield score_sample(sample, ruleset)


def write_results(results: Iterable[Result], path: Path) -> int:
    rows = sorted(results, key=lambda r: r.id)
    text = "".join(json.dumps(r.to_json(), sort_keys=True) + "\n" for r in rows)
    path.write_text(text, encoding="utf-8", newline="\n")
    return len(rows)


def read_results(path: Path) -> list[Result]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return [Result.from_json(json.loads(line)) for line in lines if line.strip()]
