"""Detection metrics, bootstrap confidence intervals, baselines and ablations (docs/11)."""

import random
import statistics
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from packsentinel_core.domain import DEFAULT_BLOCK_THRESHOLD, DEFAULT_WARN_THRESHOLD
from packsentinel_eval.harness import Result
from packsentinel_eval.samples import Label

Predict = Callable[[Result], bool]


@dataclass(frozen=True)
class Confusion:
    tp: int
    fp: int
    tn: int
    fn: int

    @property
    def precision(self) -> float | None:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else None

    @property
    def recall(self) -> float | None:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None

    @property
    def fpr(self) -> float | None:
        return self.fp / (self.fp + self.tn) if self.fp + self.tn else None

    @property
    def f1(self) -> float | None:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p is not None and r is not None and p + r else None


def confusion(results: Sequence[Result], predict: Predict) -> Confusion:
    tp = fp = tn = fn = 0
    for r in results:
        positive = predict(r)
        if r.label is Label.MALICIOUS:
            tp, fn = (tp + 1, fn) if positive else (tp, fn + 1)
        else:
            fp, tn = (fp + 1, tn) if positive else (fp, tn + 1)
    return Confusion(tp, fp, tn, fn)


def at_threshold(threshold: int, score: Callable[[Result], int] = lambda r: r.score) -> Predict:
    return lambda r: score(r) >= threshold


def bootstrap_ci(
    results: Sequence[Result],
    predict: Predict,
    metric: Callable[[Confusion], float | None],
    *,
    iterations: int = 2000,
    seed: int = 0,
    level: float = 0.95,
) -> tuple[float, float] | None:
    """Percentile interval, resampling whole groups within each class, so a campaign of
    near-identical packages counts as one draw and the class balance stays fixed."""
    by_class: dict[Label, dict[str, list[Result]]] = {}
    for r in results:
        by_class.setdefault(r.label, {}).setdefault(r.group, []).append(r)
    rng = random.Random(seed)  # noqa: S311 - reproducible resampling, not security
    values: list[float] = []
    for _ in range(iterations):
        draw: list[Result] = []
        for groups in by_class.values():
            keys = list(groups)
            for _ in keys:
                draw.extend(groups[rng.choice(keys)])
        value = metric(confusion(draw, predict))
        if value is not None:
            values.append(value)
    if not values:
        return None
    values.sort()
    tail = (1 - level) / 2
    low = values[int(tail * (len(values) - 1))]
    high = values[int((1 - tail) * (len(values) - 1))]
    return low, high


def pr_curve(results: Sequence[Result], thresholds: Sequence[int]) -> list[tuple[int, Confusion]]:
    return [(t, confusion(results, at_threshold(t))) for t in thresholds]


def percentile(values: Sequence[float], q: float) -> float | None:
    if not values:
        return None
    if len(values) == 1:
        return values[0]
    return statistics.quantiles(values, n=100, method="inclusive")[round(q) - 1]


# ----------------------------------------------------------------- systems compared
@dataclass(frozen=True)
class System:
    name: str
    description: str
    warn: Predict
    block: Predict


def _packsentinel(name: str, description: str, without: tuple[str, ...] = ()) -> System:
    def score(r: Result) -> int:
        return r.score_without(without) if without else r.score

    return System(
        name,
        description,
        at_threshold(DEFAULT_WARN_THRESHOLD, score),
        at_threshold(DEFAULT_BLOCK_THRESHOLD, score),
    )


def systems() -> list[System]:
    def install_script(r: Result) -> bool:
        return r.has_install_script

    return [
        _packsentinel("PackSentinel", "all static, metadata and diff rules"),
        System(
            "Install-script rule",
            "naive baseline: flag anything with a preinstall, install or postinstall script",
            install_script,
            install_script,
        ),
        _packsentinel("without diff", "diff.* points removed", ("diff",)),
        _packsentinel("without meta", "meta.* points removed", ("meta",)),
        _packsentinel("without static", "static.* points removed", ("static",)),
        _packsentinel("static only", "meta.* and diff.* points removed", ("meta", "diff")),
    ]
