"""Domain vocabulary shared by the API, workers, CLI and evaluation code.

These mirror docs/07-detection-engine.md and docs/08-data-model.md.
"""

from enum import StrEnum


class Ecosystem(StrEnum):
    NPM = "npm"


class Verdict(StrEnum):
    ALLOW = "allow"
    WARN = "warn"
    BLOCK = "block"
    ERROR = "error"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SignalFamily(StrEnum):
    STATIC = "static"
    META = "meta"
    DIFF = "diff"
    DYNAMIC = "dynamic"


_FAMILY_ALIASES = {"dyn": SignalFamily.DYNAMIC}


def family_of(rule_id: str) -> SignalFamily:
    """The signal family a rule ID belongs to: ``static.x`` -> static, ``dyn.x`` -> dynamic."""
    prefix = rule_id.split(".", 1)[0]
    return _FAMILY_ALIASES.get(prefix) or SignalFamily(prefix)


DEFAULT_WARN_THRESHOLD = 40
DEFAULT_BLOCK_THRESHOLD = 70


def verdict_for_score(
    score: int,
    warn_threshold: int = DEFAULT_WARN_THRESHOLD,
    block_threshold: int = DEFAULT_BLOCK_THRESHOLD,
) -> Verdict:
    """Map a 0-100 risk score to a verdict using policy thresholds."""
    if not 0 <= score <= 100:
        raise ValueError(f"score must be within 0..100, got {score}")
    if not 0 <= warn_threshold <= block_threshold <= 100:
        raise ValueError("thresholds must satisfy 0 <= warn <= block <= 100")
    if score >= block_threshold:
        return Verdict.BLOCK
    if score >= warn_threshold:
        return Verdict.WARN
    return Verdict.ALLOW
