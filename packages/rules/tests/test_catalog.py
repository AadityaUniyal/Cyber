from packsentinel_core.domain import SignalFamily
from packsentinel_rules import load_ruleset
from packsentinel_rules.catalog import rule_catalog


def test_catalog_covers_every_family_with_unique_ids_and_descriptions() -> None:
    catalog = rule_catalog(load_ruleset())
    ids = [r.id for r in catalog]
    assert len(ids) == len(set(ids))
    assert {r.family for r in catalog} >= {
        SignalFamily.STATIC,
        SignalFamily.META,
        SignalFamily.DIFF,
        SignalFamily.DYNAMIC,
    }
    assert {"static.unsafe_archive", "meta.established_package", "diff.new_capability"} <= set(ids)
    assert "dyn.honeytoken_exfil" in ids
    assert all(len(r.description) > 30 for r in catalog)
    assert ids == sorted(ids)
