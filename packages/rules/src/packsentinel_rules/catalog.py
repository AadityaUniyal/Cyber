"""Every rule PackSentinel can report, with its explanation: the source for the dashboard's
rule pages and for explaining a finding next to its evidence."""

from dataclasses import dataclass

from packsentinel_core.domain import Severity, SignalFamily, family_of
from packsentinel_rules.analysis import (
    ESTABLISHED_RULE,
    ESTABLISHED_WEIGHT,
    UNSAFE_ARCHIVE_RULE,
    UNSAFE_ARCHIVE_WEIGHT,
)
from packsentinel_rules.context import CONTEXT_RULES
from packsentinel_rules.dynamic import DESCRIPTIONS as DYNAMIC_DESCRIPTIONS
from packsentinel_rules.dynamic import RULES as DYNAMIC_RULES
from packsentinel_rules.engine import Ruleset


@dataclass(frozen=True)
class RuleInfo:
    id: str
    severity: Severity
    weight: int
    description: str

    @property
    def family(self) -> SignalFamily:
        return family_of(self.id)


# Findings the analyzer emits itself rather than through a registered rule.
BUILT_IN = (
    RuleInfo(
        UNSAFE_ARCHIVE_RULE,
        Severity.CRITICAL,
        UNSAFE_ARCHIVE_WEIGHT,
        "The tarball was refused by the safe extractor (path traversal, links, special "
        "files or a decompression bomb). npm's own tooling never produces such archives, "
        "so this blocks the version on its own.",
    ),
    RuleInfo(
        ESTABLISHED_RULE,
        Severity.INFO,
        ESTABLISHED_WEIGHT,
        "Dampener: the package was at least a year old when this version was published, a "
        "previous release was compared, and nothing risky changed (no maintainer change, "
        "lost provenance, version jump or new capability). Lowers the score, never below 0.",
    ),
)


def rule_catalog(ruleset: Ruleset) -> list[RuleInfo]:
    infos = [RuleInfo(r.id, r.severity, r.weight, r.description) for r in ruleset.rules]
    infos += [RuleInfo(r.id, r.severity, r.weight, r.description) for r in CONTEXT_RULES]
    infos += BUILT_IN
    infos += [
        RuleInfo(rule_id, severity, weight, DYNAMIC_DESCRIPTIONS[rule_id])
        for rule_id, (severity, weight) in DYNAMIC_RULES.items()
    ]
    return sorted(infos, key=lambda r: r.id)
