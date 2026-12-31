from packsentinel_rules import load_ruleset
from packsentinel_rules.attack import RULE_TECHNIQUES, TACTICS, TECHNIQUES, techniques_for
from packsentinel_rules.catalog import rule_catalog


def test_every_rule_has_an_explicit_attack_decision() -> None:
    # A new rule must state its techniques (or none) before it ships.
    ids = {r.id for r in rule_catalog(load_ruleset())}
    assert ids == set(RULE_TECHNIQUES)


def test_mapped_techniques_exist_and_use_known_tactics() -> None:
    for technique_ids in RULE_TECHNIQUES.values():
        assert set(technique_ids) <= set(TECHNIQUES)
    assert {t.tactic for t in TECHNIQUES.values()} <= set(TACTICS)
    assert all(t.id.startswith("T") for t in TECHNIQUES.values())


def test_techniques_for_a_rule() -> None:
    exfil = techniques_for("dyn.honeytoken_exfil")
    assert [t.id for t in exfil] == ["T1552.001", "T1041"]
    assert exfil[0].url == "https://attack.mitre.org/techniques/T1552/001/"
    assert techniques_for("meta.new_package") == []
    assert techniques_for("not.a_rule") == []
