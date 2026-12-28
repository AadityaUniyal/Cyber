"""PackSentinel detection rules (docs/07-detection-engine.md, ADR 0008)."""

from packsentinel_rules.engine import (
    ANALYZER_VERSION,
    ENGINE_VERSION,
    Finding,
    PackageContents,
    PackageFile,
    Rule,
    Ruleset,
    load_package,
    load_ruleset,
)
from packsentinel_rules.scoring import Score, score_findings

__all__ = [
    "ANALYZER_VERSION",
    "ENGINE_VERSION",
    "Finding",
    "PackageContents",
    "PackageFile",
    "Rule",
    "Ruleset",
    "Score",
    "load_package",
    "load_ruleset",
    "score_findings",
]
