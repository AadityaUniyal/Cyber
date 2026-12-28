"""Every rule must fire on its positive fixtures and stay silent on its negative ones.

Fixtures live in packages/rules/fixtures/<rule_id>/{positive,negative}/<case>/ and are
small, benign imitations of real-world patterns. They never contain working malware.
"""

import time
from pathlib import Path

import pytest

from packsentinel_core.domain import Severity
from packsentinel_rules import load_package, load_ruleset
from packsentinel_rules.engine import PatternRule

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
RULESET = load_ruleset()
# Produced by the analyzer itself rather than by scanning files, so no fixtures.
NO_FIXTURES_NEEDED: set[str] = set()


def cases(kind: str) -> list[tuple[str, Path]]:
    return [
        (rule.id, case)
        for rule in RULESET.rules
        for case in sorted((FIXTURES / rule.id / kind).glob("*"))
        if case.is_dir()
    ]


@pytest.mark.parametrize("rule_id", [r.id for r in RULESET.rules])
def test_every_rule_has_positive_and_negative_fixtures(rule_id: str) -> None:
    if rule_id in NO_FIXTURES_NEEDED:
        pytest.skip("no file-based fixtures for this rule")
    for kind in ("positive", "negative"):
        assert any((FIXTURES / rule_id / kind).glob("*/package.json")), f"{rule_id}: no {kind}"


@pytest.mark.parametrize(("rule_id", "case"), cases("positive"), ids=lambda v: str(v)[-40:])
def test_positive_fixture_fires(rule_id: str, case: Path) -> None:
    findings = RULESET.run(load_package(case), only=[rule_id])
    assert any(f.rule_id == rule_id and f.severity is not Severity.INFO for f in findings), (
        f"{rule_id} did not fire on {case.name}"
    )


@pytest.mark.parametrize(("rule_id", "case"), cases("negative"), ids=lambda v: str(v)[-40:])
def test_negative_fixture_is_silent(rule_id: str, case: Path) -> None:
    findings = RULESET.run(load_package(case), only=[rule_id])
    assert findings == [], f"{rule_id} false positive on {case.name}: {findings}"


def test_no_fixture_directories_for_unknown_rules() -> None:
    known = {r.id for r in RULESET.rules}
    stray = {p.name for p in FIXTURES.iterdir() if p.is_dir()} - known
    assert not stray, f"fixtures for rules that do not exist: {stray}"


ADVERSARIAL_INPUTS = [
    "a" * 1_000_000,
    "(" * 200_000 + ")" * 200_000,
    "\\x" * 300_000,
    "_0x" * 300_000,
    "https://" + "1." * 200_000,
    "process.env." * 80_000,
    " " * 1_000_000,
    "'" * 500_000,
]


@pytest.mark.parametrize("text", ADVERSARIAL_INPUTS, ids=lambda t: repr(t[:12]))
def test_patterns_are_fast_on_adversarial_input(text: str) -> None:
    """Threat model T4: a crafted file must not stall a worker through regex backtracking."""
    for rule in RULESET.rules:
        if not isinstance(rule, PatternRule):
            continue
        for pattern in rule.patterns:
            start = time.perf_counter()
            for _ in pattern.finditer(text):
                pass
            assert time.perf_counter() - start < 2.0, f"{rule.id}: {pattern.pattern} too slow"


def test_ruleset_hash_is_stable() -> None:
    assert load_ruleset().hash == RULESET.hash
