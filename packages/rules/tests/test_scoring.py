from packsentinel_core.domain import Severity, Verdict
from packsentinel_rules.engine import Finding
from packsentinel_rules.scoring import score_findings


def f(rule_id: str, weight: int, confidence: float = 1.0) -> Finding:
    return Finding(rule_id, Severity.HIGH, weight, "m", confidence=confidence)


def test_no_findings_is_allow() -> None:
    score = score_findings([])
    assert (score.value, score.verdict, score.contributions) == (0, Verdict.ALLOW, {})


def test_each_rule_counts_once_at_its_strongest_finding() -> None:
    score = score_findings([f("static.a", 10, 0.5), f("static.a", 10, 0.9), f("static.a", 10)])
    assert score.value == 10
    assert score.contributions == {"static.a": 10.0}


def test_breadth_across_rules_adds_up_to_verdicts() -> None:
    assert score_findings([f("static.a", 25), f("static.b", 20)]).verdict is Verdict.WARN
    assert score_findings([f("static.a", 25), f("static.b", 25), f("static.c", 20)]).verdict is (
        Verdict.BLOCK
    )


def test_score_is_capped_at_100() -> None:
    assert score_findings([f(f"static.r{i}", 30) for i in range(10)]).value == 100


def test_zero_weight_notes_do_not_score() -> None:
    assert score_findings([f("static.engine_rule_error", 0)]).value == 0


def test_custom_thresholds() -> None:
    assert score_findings([f("static.a", 30)], warn_threshold=20).verdict is Verdict.WARN
    assert score_findings([f("static.a", 30)], warn_threshold=10, block_threshold=30).verdict is (
        Verdict.BLOCK
    )


def test_negative_weights_lower_the_score_but_not_below_zero() -> None:
    assert score_findings([f("static.a", 30), f("meta.established_package", -15)]).value == 15
    assert score_findings([f("static.a", 5), f("meta.established_package", -15)]).value == 0
