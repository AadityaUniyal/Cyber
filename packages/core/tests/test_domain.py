import pytest

from packsentinel_core.domain import Verdict, verdict_for_score


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0, Verdict.ALLOW),
        (39, Verdict.ALLOW),
        (40, Verdict.WARN),
        (69, Verdict.WARN),
        (70, Verdict.BLOCK),
        (100, Verdict.BLOCK),
    ],
)
def test_default_thresholds(score: int, expected: Verdict) -> None:
    assert verdict_for_score(score) is expected


def test_custom_thresholds() -> None:
    assert verdict_for_score(50, warn_threshold=20, block_threshold=50) is Verdict.BLOCK


@pytest.mark.parametrize("score", [-1, 101])
def test_rejects_out_of_range_score(score: int) -> None:
    with pytest.raises(ValueError, match="score"):
        verdict_for_score(score)


def test_rejects_inverted_thresholds() -> None:
    with pytest.raises(ValueError, match="thresholds"):
        verdict_for_score(10, warn_threshold=80, block_threshold=60)


def test_family_of_maps_rule_prefixes() -> None:
    from packsentinel_core.domain import SignalFamily, family_of

    assert family_of("static.env_harvest") is SignalFamily.STATIC
    assert family_of("dyn.honeytoken_exfil") is SignalFamily.DYNAMIC
    with pytest.raises(ValueError):
        family_of("bogus.rule")
