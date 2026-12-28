import json

from packsentinel_rules import Snapshot, evaluate
from packsentinel_rules.diff_rules import summarize_diff
from packsentinel_rules.engine import Finding
from packsentinel_rules.testing import snap

CLEAN = {"index.js": "module.exports = (a, b) => a + b;\n"}
NETWORKED = {
    "index.js": 'const https = require("https");\nmodule.exports = () => https.get("https://x.test");\n'
}


def findings(cur: Snapshot, prev: Snapshot | None) -> dict[str, Finding]:
    return {f.rule_id: f for f in evaluate(cur, prev) if f.weight != 0}


def test_new_capability_is_reported_with_its_file() -> None:
    found = findings(snap("1.0.1", files=NETWORKED), snap("1.0.0", files=CLEAN))
    assert found["diff.new_capability"].file_path == "index.js"
    assert "network access" in found["diff.new_capability"].message


def test_existing_capability_is_not_new() -> None:
    found = findings(snap("1.0.1", files=NETWORKED), snap("1.0.0", files=NETWORKED))
    assert "diff.new_capability" not in found


def test_no_previous_release_means_no_diff_findings() -> None:
    assert not any(r.startswith("diff.") for r in findings(snap(files=NETWORKED), None))


def test_unreadable_previous_release_means_no_diff_findings() -> None:
    prev = snap("1.0.0", files=CLEAN)
    prev.contents = None
    assert not any(r.startswith("diff.") for r in findings(snap("1.0.1", files=NETWORKED), prev))


def test_install_script_added_or_changed() -> None:
    m = {"name": "demo-lib", "repository": "x"}
    hooked = {**m, "scripts": {"postinstall": "node setup.js"}}
    changed = {**m, "scripts": {"postinstall": "node other.js"}}
    assert "diff.new_install_script" in findings(snap("1.0.1", manifest=hooked), snap(manifest=m))
    assert "diff.new_install_script" in findings(snap("1.0.1", manifest=changed),
                                                 snap(manifest=hooked))  # fmt: skip
    same = findings(snap("1.0.1", manifest=hooked), snap(manifest=hooked))
    assert "diff.new_install_script" not in same


def test_new_obfuscated_file() -> None:
    blob = "".join(f"\\x{i % 256:02x}" for i in range(40))
    obf = {**CLEAN, "lib__payload.js": f'module.exports = "{blob}";\n'}
    found = findings(snap("1.0.1", files=obf), snap(files=CLEAN))
    assert found["diff.new_obfuscated_file"].file_path == "lib/payload.js"


def test_new_dependency() -> None:
    before = {"name": "demo-lib", "repository": "x", "dependencies": {"a": "1"}}
    after = {**before, "dependencies": {"a": "1", "flatmap-thing": "0.1"}}
    found = findings(snap("1.0.1", manifest=after), snap(manifest=before))
    assert found["diff.new_dependency"].evidence == "flatmap-thing"


def test_size_anomaly_only_for_patch_releases() -> None:
    prev = snap("1.2.0", unpacked_bytes=20_000)
    assert "diff.size_anomaly" in findings(snap("1.2.1", unpacked_bytes=400_000), prev)
    assert "diff.size_anomaly" not in findings(snap("1.3.0", unpacked_bytes=400_000), prev)
    assert "diff.size_anomaly" not in findings(snap("1.2.1", unpacked_bytes=50_000), prev)


def test_summary_describes_what_changed() -> None:
    before = {"name": "demo-lib", "repository": "x", "dependencies": {"a": "1", "gone": "1"}}
    after = {**before, "dependencies": {"a": "1", "new-dep": "1"},
             "scripts": {"postinstall": "node setup.js"}}  # fmt: skip
    prev = snap("1.0.0", manifest=before, files=CLEAN, maintainers=("alice",),
                unpacked_bytes=1000, has_provenance=True)  # fmt: skip
    cur = snap("1.0.1", manifest=after, files=NETWORKED, maintainers=("mallory",),
               unpacked_bytes=1500, has_provenance=False)  # fmt: skip
    summary = summarize_diff(cur, prev)
    assert summary is not None
    assert json.loads(json.dumps(summary)) == summary  # stored as JSON
    assert summary["baseline_version"] == "1.0.0"
    assert summary["capabilities"]["added"] == [{"name": "network access", "file": "index.js"}]
    assert summary["install_scripts"] == {"before": {}, "after": {"postinstall": "node setup.js"}}
    assert summary["dependencies"] == {"added": ["new-dep"], "removed": ["gone"]}
    assert summary["maintainers"] == {"added": ["mallory"], "removed": ["alice"]}
    assert summary["unpacked_bytes"] == {"before": 1000, "after": 1500}
    assert summary["provenance"] == {"before": True, "after": False}


def test_no_summary_without_a_baseline() -> None:
    assert summarize_diff(snap(), None) is None
