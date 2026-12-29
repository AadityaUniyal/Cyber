"""Turn analysis results into gate decisions under a project's policy.

The analysis verdict is a fact about a package version. The gate decision is that fact
seen through one team's policy: their thresholds, a cooldown for brand-new releases,
explicit allow and deny lists, and what to do when an analysis is not ready in time.
Everything here is a pure function so the API and the CLI decide the same way
(docs/06-api.md, docs/07-detection-engine.md).
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from packsentinel_core.domain import (
    DEFAULT_BLOCK_THRESHOLD,
    DEFAULT_WARN_THRESHOLD,
    verdict_for_score,
)
from packsentinel_core.packages import InvalidPackageRef, validate_npm_name

MAX_LIST_ENTRIES = 500


class GateVerdict(StrEnum):
    ALLOW = "allow"
    PENDING = "pending"
    WARN = "warn"
    ERROR = "error"
    BLOCK = "block"


# Worst first. An error ranks above warn: a package we could not check is never let
# through quietly.
_SEVERITY = {
    GateVerdict.BLOCK: 4,
    GateVerdict.ERROR: 3,
    GateVerdict.WARN: 2,
    GateVerdict.PENDING: 1,
    GateVerdict.ALLOW: 0,
}


class ListEntry(BaseModel):
    """``name`` matches every version, ``name@version`` one version.

    ``expires`` (last valid day, UTC) makes an allow entry lapse, so an exception granted
    for a false positive is reviewed again instead of living forever (threat model T11).
    Deny entries never lapse: an expired ban must not silently let a package through.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    package: str = Field(min_length=1, max_length=471)
    reason: str = Field(min_length=1, max_length=500)
    expires: date | None = None

    @field_validator("package")
    @classmethod
    def _valid_package(cls, value: str) -> str:
        at = value.rfind("@")  # index 0 is a scope, not a version separator
        name, version = (value[:at], value[at + 1 :]) if at > 0 else (value, None)
        if version == "":
            raise ValueError("version after '@' must not be empty")
        try:
            validate_npm_name(name)
        except InvalidPackageRef as exc:
            raise ValueError(str(exc)) from exc
        return value

    def matches(self, name: str, version: str) -> bool:
        return self.package in (name, f"{name}@{version}")

    def lapsed(self, now: datetime) -> bool:
        return self.expires is not None and now.astimezone(UTC).date() > self.expires


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    warn_threshold: int = Field(default=DEFAULT_WARN_THRESHOLD, ge=0, le=100)
    block_threshold: int = Field(default=DEFAULT_BLOCK_THRESHOLD, ge=0, le=100)
    # Releases younger than this are held at warn at least: most malicious versions are
    # found and pulled within days, so waiting is a cheap and effective control.
    min_release_age_hours: int = Field(default=0, ge=0, le=24 * 365)
    allow: list[ListEntry] = Field(default_factory=list, max_length=MAX_LIST_ENTRIES)
    deny: list[ListEntry] = Field(default_factory=list, max_length=MAX_LIST_ENTRIES)
    # Fail closed by default: an analysis that did not finish counts as an error.
    on_timeout: Literal["error", "warn", "allow"] = "error"
    # Git, file and foreign-registry dependencies cannot be checked by the server.
    on_unverifiable: Literal["block", "error", "warn", "allow"] = "warn"

    @model_validator(mode="after")
    def _ordered_thresholds(self) -> "Policy":
        if self.warn_threshold > self.block_threshold:
            raise ValueError("warn_threshold must not exceed block_threshold")
        return self


@dataclass(frozen=True)
class ItemFacts:
    """What the server knows about one locked package."""

    name: str
    version: str
    score: int | None = None  # None until a current analysis has finished
    analysis_failed: bool = False
    published_at: datetime | None = None
    locked_integrity: str | None = None
    known_integrity: str | None = None
    advisories: tuple[str, ...] = ()  # published malicious-package advisories, e.g. MAL-...


@dataclass(frozen=True)
class Decision:
    verdict: GateVerdict
    reason: str


def _hashes(integrity: str | None) -> dict[str, str]:
    """Parse an SRI string such as ``sha512-abc sha1-def`` into {algorithm: digest}."""
    out: dict[str, str] = {}
    for token in (integrity or "").split():
        algo, sep, digest = token.partition("-")
        if sep and digest:
            out[algo.lower()] = digest.split("?", 1)[0]
    return out


def integrity_mismatch(locked: str | None, known: str | None) -> bool:
    """True when both sides share a hash algorithm and the digests differ."""
    a, b = _hashes(locked), _hashes(known)
    return any(a[algo] != b[algo] for algo in a.keys() & b.keys())


def evaluate_item(
    policy: Policy, facts: ItemFacts, now: datetime, *, timed_out: bool = False
) -> Decision:
    for entry in policy.deny:
        if entry.matches(facts.name, facts.version):
            return Decision(GateVerdict.BLOCK, f"denied by policy: {entry.reason}")
    if integrity_mismatch(facts.locked_integrity, facts.known_integrity):
        return Decision(GateVerdict.BLOCK, "lockfile integrity does not match the registry tarball")
    if facts.advisories:
        # Confirmed malware beats the allow list, which exists for heuristic false positives.
        return Decision(GateVerdict.BLOCK, f"known malicious: {', '.join(facts.advisories)}")
    for entry in policy.allow:
        if entry.matches(facts.name, facts.version) and not entry.lapsed(now):
            return Decision(GateVerdict.ALLOW, f"allowed by policy: {entry.reason}")

    if facts.analysis_failed:
        return Decision(GateVerdict.ERROR, "analysis failed")
    if facts.score is None:
        if not timed_out:
            return Decision(GateVerdict.PENDING, "analysis in progress")
        return Decision(GateVerdict(policy.on_timeout), "analysis did not finish in time")

    verdict = GateVerdict(
        verdict_for_score(facts.score, policy.warn_threshold, policy.block_threshold)
    )
    reason = f"risk score {facts.score}"
    if verdict is GateVerdict.ALLOW and policy.min_release_age_hours and facts.published_at:
        published = facts.published_at
        if published.tzinfo is None:  # some databases drop the zone; stored times are UTC
            published = published.replace(tzinfo=UTC)
        age = now - published
        if age < timedelta(hours=policy.min_release_age_hours):
            hours = max(int(age.total_seconds() // 3600), 0)
            return Decision(
                GateVerdict.WARN,
                f"published {hours}h ago, policy waits {policy.min_release_age_hours}h",
            )
    return Decision(verdict, reason)


def overall(verdicts: Iterable[GateVerdict]) -> GateVerdict:
    """The worst item decides the scan. An empty scan passes."""
    return max(verdicts, key=_SEVERITY.__getitem__, default=GateVerdict.ALLOW)


def evaluate_unverifiable(policy: Policy, reason: str) -> Decision:
    return Decision(GateVerdict(policy.on_unverifiable), f"cannot be checked: {reason}")
