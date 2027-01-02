"""static.env_harvest in bundles: one file, many unrelated modules."""

from packsentinel_rules.testing import RULESET, contents

WALK = "Object.keys(process.env).forEach(k => out[k] = process.env[k]);"
SEND = 'const https = require("https");'
PAD = "var x = 1;\n"  # unrelated bundled code


def harvest(text: str) -> list[float]:
    pkg = contents({"name": "demo"}, **{"index.js": text})
    return [f.confidence for f in RULESET.run(pkg, only=["static.env_harvest"])]


def test_walk_next_to_a_send_is_confident() -> None:
    assert harvest(PAD * 5000 + WALK + SEND + PAD * 5000) == [0.8]


def test_walk_far_from_any_send_in_a_bundle_is_weak() -> None:
    # Like next's compiled server: a module filters NEXT_* variables, fetch is 100 KB away.
    assert harvest(SEND + PAD * 10000 + WALK + PAD * 100) == [0.3]


def test_small_file_keeps_file_scope() -> None:
    # A hand-written dropper: require at the top, harvest further down.
    assert harvest(SEND + PAD * 500 + WALK) == [0.8]


def test_serialised_env_is_reported_anywhere() -> None:
    assert harvest(PAD * 10000 + "send(JSON.stringify(process.env))") == [1.0]
