"""Name-similarity check against popular packages (docs/07, ``meta.typosquat``)."""

import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources

# Short names are too dense: almost every 3-letter string is one edit from another one.
MIN_LENGTH_FOR_EDIT_DISTANCE = 5


@lru_cache
def popular_names() -> frozenset[str]:
    text = resources.files("packsentinel_rules").joinpath("data/popular/npm.txt").read_text()
    return frozenset(
        line.strip().lower() for line in text.splitlines() if line.strip() and line[0] != "#"
    )


def _normalize(name: str) -> str:
    """Collapse the variations squatters use: separators, a js suffix, a node- prefix."""
    bare = name.lower().split("/", 1)[-1]
    bare = re.sub(r"^node[-_.]?", "", bare)
    bare = re.sub(r"[-_.]?js$", "", bare)
    return re.sub(r"[-_.]", "", bare)


def osa_distance(a: str, b: str, limit: int = 2) -> int:
    """Optimal string alignment distance (edits plus adjacent swaps), capped at ``limit+1``."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


@dataclass(frozen=True)
class Lookalike:
    target: str
    reason: str


def find_lookalike(name: str) -> Lookalike | None:
    """Unscoped names are compared with unscoped popular names, scoped with scoped.
    ``@someone/react`` is deliberately not compared with ``react``: scopes are owned, and
    flagging every scoped fork of a popular name would bury the real signal."""
    lowered = name.lower()
    popular = popular_names()
    if lowered in popular or lowered.startswith("@types/"):
        return None
    scoped = "/" in lowered
    targets = sorted(t for t in popular if ("/" in t) == scoped)
    if not scoped:
        normalized = _normalize(lowered)
        for target in targets:
            if normalized == _normalize(target):
                return Lookalike(target, "same name apart from separators, prefix or js suffix")
    if len(lowered) < MIN_LENGTH_FOR_EDIT_DISTANCE:
        return None
    for target in targets:
        if len(target) >= MIN_LENGTH_FOR_EDIT_DISTANCE and osa_distance(lowered, target, 1) == 1:
            return Lookalike(target, "one character edit or swap away")
    return None
