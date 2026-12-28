from datetime import timedelta

from packsentinel_rules import evaluate
from packsentinel_rules.engine import Finding
from packsentinel_rules.testing import DAY0, snap


def ids(findings: list[Finding]) -> set[str]:
    return {f.rule_id for f in findings if f.weight != 0}


def test_new_package_is_measured_at_publish_time() -> None:
    young = snap(package_created_at=DAY0, published_at=DAY0 + timedelta(days=2))
    old = snap(package_created_at=DAY0, published_at=DAY0 + timedelta(days=30))
    assert "meta.new_package" in ids(evaluate(young, None))
    assert "meta.new_package" not in ids(evaluate(old, None))


def test_typosquat_name() -> None:
    assert "meta.typosquat" in ids(evaluate(snap(name="crossenv"), None))
    assert "meta.typosquat" not in ids(evaluate(snap(name="cross-env"), None))


def test_maintainer_replacement_beats_addition() -> None:
    prev = snap("1.0.0", maintainers=("alice",))
    replaced = [f for f in evaluate(snap("1.0.1", maintainers=("mallory",)), prev)
                if f.rule_id == "meta.maintainer_change"]  # fmt: skip
    added = [f for f in evaluate(snap("1.0.1", maintainers=("alice", "bob")), prev)
             if f.rule_id == "meta.maintainer_change"]  # fmt: skip
    assert replaced[0].confidence == 1.0 and "mallory" in replaced[0].message
    assert added[0].confidence == 0.6
    same = evaluate(snap("1.0.1", maintainers=("alice",)), prev)
    assert "meta.maintainer_change" not in ids(same)


def test_removed_maintainer_alone_is_not_flagged() -> None:
    prev = snap("1.0.0", maintainers=("alice", "bob"))
    assert "meta.maintainer_change" not in ids(
        evaluate(snap("1.0.1", maintainers=("alice",)), prev)
    )


def test_provenance_dropped() -> None:
    prev = snap("1.0.0", has_provenance=True)
    assert "meta.provenance_dropped" in ids(evaluate(snap("1.0.1", has_provenance=False), prev))
    assert "meta.provenance_dropped" not in ids(evaluate(snap("1.0.1", has_provenance=True), prev))
    unknown = snap("1.0.1", has_provenance=None)  # registry did not say: no signal
    assert "meta.provenance_dropped" not in ids(evaluate(unknown, prev))


def test_version_jump_and_dependency_confusion() -> None:
    assert "meta.version_jump" in ids(evaluate(snap("12.0.0"), snap("1.4.0")))
    assert "meta.version_jump" not in ids(evaluate(snap("2.0.0"), snap("1.4.0")))
    assert "meta.version_jump" in ids(evaluate(snap("99.0.0"), None))
    assert "meta.version_jump" not in ids(evaluate(snap("3.0.0"), None))


def test_no_repository() -> None:
    bare = snap(manifest={"name": "demo-lib", "version": "1.0.0"})
    with_object = snap(manifest={"name": "x", "repository": {"url": "git+https://x.test/x.git"}})
    assert "meta.no_repository" in ids(evaluate(bare, None))
    assert "meta.no_repository" not in ids(evaluate(with_object, None))
