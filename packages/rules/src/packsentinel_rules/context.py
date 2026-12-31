"""Rules that look beyond one package's files: registry metadata and the previous release.

Static rules (engine.py) see only the unpacked files. The rules registered here receive a
``Snapshot`` of the version being analyzed and, when available, of the release before it.
That is what lets them say "this capability is new" rather than "this capability exists".
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from packsentinel_core.domain import Severity
from packsentinel_rules.engine import Finding, PackageContents


@dataclass(frozen=True)
class VersionFacts:
    """What the registry told us about one version (stored at ingest)."""

    name: str
    version: str
    published_at: datetime | None = None
    package_created_at: datetime | None = None
    maintainers: tuple[str, ...] = ()
    has_provenance: bool | None = None
    provenance_status: str | None = None  # verified / invalid / unavailable (worker)
    provenance_repo: str | None = None  # source repository named by the signing certificate
    unpacked_bytes: int | None = None


@dataclass
class Snapshot:
    facts: VersionFacts
    contents: PackageContents | None = None  # None when the archive could not be unpacked
    static: list[Finding] = field(default_factory=list)

    @property
    def manifest(self) -> dict[str, Any]:
        return (self.contents.manifest if self.contents else None) or {}

    def fired(self, rule_id: str) -> list[Finding]:
        return [f for f in self.static if f.rule_id == rule_id and f.weight > 0]


ContextFunc = Callable[["ContextRule", Snapshot, Snapshot | None], Iterable[Finding]]


@dataclass(frozen=True)
class ContextRule:
    id: str
    severity: Severity
    weight: int  # may be negative: a dampener that lowers the score
    description: str
    func: ContextFunc
    needs_previous: bool = False

    def check(self, current: Snapshot, previous: Snapshot | None) -> Iterable[Finding]:
        if self.needs_previous and previous is None:
            return ()
        return self.func(self, current, previous)

    def finding(self, message: str, **kwargs: Any) -> Finding:
        return Finding(self.id, self.severity, self.weight, message, **kwargs)


CONTEXT_RULES: list[ContextRule] = []


def context_rule(
    rule_id: str,
    severity: Severity,
    weight: int,
    description: str,
    *,
    needs_previous: bool = False,
) -> Callable[[ContextFunc], ContextRule]:
    def register(func: ContextFunc) -> ContextRule:
        rule = ContextRule(
            rule_id, severity, weight, " ".join(description.split()), func, needs_previous
        )
        CONTEXT_RULES.append(rule)
        return rule

    return register
