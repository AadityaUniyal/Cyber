from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from packsentinel_core.policy import (
    Decision,
    GateVerdict,
    ItemFacts,
    ListEntry,
    Policy,
    evaluate_item,
    evaluate_unverifiable,
    integrity_mismatch,
    overall,
)

NOW = datetime(2026, 12, 1, 12, tzinfo=UTC)


def decide(policy: Policy | None = None, *, timed_out: bool = False, **facts: object) -> Decision:
    base: dict[str, object] = {"name": "left-pad", "version": "1.3.0", "score": 5}
    base.update(facts)
    return evaluate_item(policy or Policy(), ItemFacts(**base), NOW, timed_out=timed_out)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("score", "expected"),
    [(0, GateVerdict.ALLOW), (39, GateVerdict.ALLOW), (40, GateVerdict.WARN),
     (69, GateVerdict.WARN), (70, GateVerdict.BLOCK), (100, GateVerdict.BLOCK)],
)  # fmt: skip
def test_default_thresholds(score: int, expected: GateVerdict) -> None:
    decision = decide(score=score)
    assert decision.verdict is expected
    assert decision.reason == f"risk score {score}"


def test_custom_thresholds_apply() -> None:
    policy = Policy(warn_threshold=20, block_threshold=50)
    assert decide(policy, score=25).verdict is GateVerdict.WARN
    assert decide(policy, score=50).verdict is GateVerdict.BLOCK


def test_threshold_order_is_validated() -> None:
    with pytest.raises(ValidationError, match="warn_threshold"):
        Policy(warn_threshold=80, block_threshold=70)


def test_unknown_policy_keys_are_rejected() -> None:
    with pytest.raises(ValidationError):
        Policy.model_validate({"warn_treshold": 10})


def test_pending_until_timeout_then_fails_closed() -> None:
    assert decide(score=None).verdict is GateVerdict.PENDING
    timed_out = decide(score=None, timed_out=True)
    assert timed_out.verdict is GateVerdict.ERROR
    assert "did not finish" in timed_out.reason


def test_on_timeout_can_be_relaxed_explicitly() -> None:
    policy = Policy(on_timeout="warn")
    assert decide(policy, score=None, timed_out=True).verdict is GateVerdict.WARN


def test_failed_analysis_is_an_error_not_an_allow() -> None:
    assert decide(score=None, analysis_failed=True).verdict is GateVerdict.ERROR


def test_cooldown_holds_young_releases_at_warn() -> None:
    policy = Policy(min_release_age_hours=72)
    young = decide(policy, published_at=NOW - timedelta(hours=5))
    assert young.verdict is GateVerdict.WARN
    assert young.reason == "published 5h ago, policy waits 72h"
    assert decide(policy, published_at=NOW - timedelta(hours=73)).verdict is GateVerdict.ALLOW


def test_cooldown_never_softens_a_block() -> None:
    policy = Policy(min_release_age_hours=72)
    assert decide(policy, score=90, published_at=NOW).verdict is GateVerdict.BLOCK


def test_deny_list_blocks_by_name_or_exact_version() -> None:
    by_name = Policy(deny=[ListEntry(package="left-pad", reason="banned")])
    assert decide(by_name) == Decision(GateVerdict.BLOCK, "denied by policy: banned")
    by_version = Policy(deny=[ListEntry(package="left-pad@1.2.0", reason="bad build")])
    assert decide(by_version).verdict is GateVerdict.ALLOW


def test_allow_list_overrides_score_but_not_deny() -> None:
    allow = ListEntry(package="left-pad@1.3.0", reason="reviewed by security")
    assert decide(Policy(allow=[allow]), score=95).verdict is GateVerdict.ALLOW
    both = Policy(allow=[allow], deny=[ListEntry(package="left-pad", reason="banned")])
    assert decide(both, score=0).verdict is GateVerdict.BLOCK


def test_allow_entries_lapse_after_their_last_day() -> None:
    def entry(expires: str) -> ListEntry:
        return ListEntry.model_validate({"package": "left-pad", "reason": "fp", "expires": expires})

    assert decide(Policy(allow=[entry("2026-12-01")]), score=95).verdict is GateVerdict.ALLOW
    lapsed = decide(Policy(allow=[entry("2026-11-30")]), score=95)
    assert lapsed == Decision(GateVerdict.BLOCK, "risk score 95")


def test_deny_entries_do_not_lapse() -> None:
    old = ListEntry.model_validate(
        {"package": "left-pad", "reason": "banned", "expires": "2020-01-01"}
    )
    assert decide(Policy(deny=[old])).verdict is GateVerdict.BLOCK


def test_scoped_list_entries_parse() -> None:
    entry = ListEntry(package="@types/node@22.10.0", reason="pinned")
    assert entry.matches("@types/node", "22.10.0")
    assert not entry.matches("@types/node", "22.9.0")
    assert ListEntry(package="@types/node", reason="ok").matches("@types/node", "1.0.0")


@pytest.mark.parametrize("package", ["left-pad@", "../etc", "@scope", "a b"])
def test_bad_list_entries_are_rejected(package: str) -> None:
    with pytest.raises(ValidationError):
        ListEntry(package=package, reason="x")


def test_integrity_mismatch_blocks_even_allow_listed() -> None:
    policy = Policy(allow=[ListEntry(package="left-pad", reason="trusted")])
    decision = decide(policy, locked_integrity="sha512-AAA", known_integrity="sha512-BBB")
    assert decision.verdict is GateVerdict.BLOCK
    assert "integrity" in decision.reason


def test_integrity_comparison_needs_a_shared_algorithm() -> None:
    assert integrity_mismatch("sha512-AAA", "sha512-BBB")
    assert not integrity_mismatch("sha512-AAA", "sha512-AAA")
    assert not integrity_mismatch("sha1-AAA", "sha512-BBB")
    assert not integrity_mismatch(None, "sha512-BBB")
    assert not integrity_mismatch("sha1-X sha512-AAA", "sha512-AAA")


def test_overall_is_the_worst_item() -> None:
    assert overall([]) is GateVerdict.ALLOW
    assert overall([GateVerdict.ALLOW, GateVerdict.PENDING]) is GateVerdict.PENDING
    assert overall([GateVerdict.WARN, GateVerdict.PENDING]) is GateVerdict.WARN
    assert overall([GateVerdict.WARN, GateVerdict.ERROR]) is GateVerdict.ERROR
    assert overall([GateVerdict.ERROR, GateVerdict.BLOCK]) is GateVerdict.BLOCK


def test_unverifiable_entries_warn_unless_policy_says_otherwise() -> None:
    default = evaluate_unverifiable(Policy(), "resolved from git.example.com")
    assert default == Decision(GateVerdict.WARN, "cannot be checked: resolved from git.example.com")
    assert evaluate_unverifiable(Policy(on_unverifiable="block"), "x").verdict is GateVerdict.BLOCK


def test_naive_publish_times_are_read_as_utc() -> None:
    naive = (NOW - timedelta(hours=1)).replace(tzinfo=None)
    assert decide(Policy(min_release_age_hours=2), published_at=naive).verdict is GateVerdict.WARN


def test_known_malicious_advisory_blocks_even_an_allowed_low_score() -> None:
    allow = Policy(allow=[ListEntry(package="left-pad@1.3.0", reason="reviewed")])
    decision = decide(allow, score=0, advisories=("MAL-2026-1",))
    assert decision.verdict is GateVerdict.BLOCK
    assert decision.reason == "known malicious: MAL-2026-1"
    assert decide(score=None, advisories=("MAL-2026-1",)).verdict is GateVerdict.BLOCK
