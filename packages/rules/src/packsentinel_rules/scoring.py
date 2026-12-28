"""Turn findings into a 0-100 risk score (docs/07-detection-engine.md, "Scoring").

    score = clamp(0, 100, sum over rules of weight(rule) x confidence(strongest finding))

Each rule counts once: a package that calls ``eval`` forty times is not forty times more
dangerous than one that calls it once. Breadth across rules is what drives the score up.
Dampeners have negative weights; they lower the score but never below zero.
"""

from collections.abc import Iterable
from dataclasses import dataclass

from packsentinel_core.domain import Verdict, verdict_for_score
from packsentinel_rules.engine import Finding


@dataclass(frozen=True)
class Score:
    value: int
    verdict: Verdict
    contributions: dict[str, float]  # rule id -> points it added, before the 100 cap


def score_findings(
    findings: Iterable[Finding],
    *,
    warn_threshold: int | None = None,
    block_threshold: int | None = None,
) -> Score:
    best: dict[str, float] = {}
    for finding in findings:
        if finding.points and abs(finding.points) > abs(best.get(finding.rule_id, 0.0)):
            best[finding.rule_id] = finding.points
    value = max(0, min(100, round(sum(best.values()))))
    thresholds = {
        k: v
        for k, v in (("warn_threshold", warn_threshold), ("block_threshold", block_threshold))
        if v is not None
    }
    return Score(value=value, verdict=verdict_for_score(value, **thresholds), contributions=best)
