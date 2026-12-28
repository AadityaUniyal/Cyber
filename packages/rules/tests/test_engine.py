import re
from pathlib import Path

import pytest

from packsentinel_core.domain import Severity
from packsentinel_rules.engine import (
    MAX_FINDINGS_PER_RULE,
    Finding,
    PackageContents,
    PackageFile,
    PatternRule,
    PythonRule,
    Ruleset,
    evidence,
    load_package,
)


def write(root: Path, rel: str, data: bytes | str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode() if isinstance(data, str) else data)


def test_load_package_strips_top_folder_and_filters(tmp_path: Path) -> None:
    write(tmp_path, "package/package.json", '{"name": "demo", "scripts": {}}')
    write(tmp_path, "package/lib/index.js", "module.exports = 1")
    write(tmp_path, "package/README.md", "# not scanned")
    write(tmp_path, "package/bin/tool.js", b"\x00\x01binary")
    pkg = load_package(tmp_path)
    assert [f.path for f in pkg.files] == ["lib/index.js", "package.json"]
    assert pkg.manifest == {"name": "demo", "scripts": {}}
    assert pkg.skipped == ["bin/tool.js"]


def test_invalid_manifest_is_tolerated(tmp_path: Path) -> None:
    write(tmp_path, "package.json", "{not json")
    assert load_package(tmp_path).manifest is None


def pkg_with(text: str, path: str = "index.js") -> PackageContents:
    return PackageContents(files=[PackageFile(path, text)])


def rule(**kw: object) -> PatternRule:
    data: dict[str, object] = {
        "id": "static.test", "severity": "medium", "weight": 5, "description": "d",
        "message": "m", "patterns": [r"\bdanger\("],
    }  # fmt: skip
    data.update(kw)
    return PatternRule.from_dict(data)


def test_pattern_rule_reports_file_line_and_evidence() -> None:
    findings = list(rule().check(pkg_with("ok()\n  danger(1)  \n")))
    assert [(f.file_path, f.line, f.evidence) for f in findings] == [("index.js", 2, "danger(1)")]


def test_pattern_rule_ignores_non_code_files() -> None:
    assert list(rule().check(pkg_with("danger()", path="notes.txt"))) == []


def test_exclude_line() -> None:
    r = rule(exclude_line=[r"//\s*safe"])
    assert list(r.check(pkg_with("danger() // safe\n"))) == []
    assert len(list(r.check(pkg_with("danger()\n")))) == 1


def test_min_matches_collapses_into_one_finding() -> None:
    r = rule(min_matches=3)
    assert list(r.check(pkg_with("danger() danger()"))) == []
    findings = list(r.check(pkg_with("danger()\ndanger()\ndanger()\n")))
    assert len(findings) == 1 and "3 occurrences" in findings[0].message


def test_evidence_is_normalised_and_truncated() -> None:
    assert evidence("a \n\t b") == "a b"
    assert len(evidence("x" * 500)) == 200


def test_findings_are_capped_per_rule() -> None:
    ruleset = Ruleset(rules=[rule()], hash="h")
    findings = ruleset.run(pkg_with("danger()\n" * 50))
    assert len([f for f in findings if f.severity is Severity.MEDIUM]) == MAX_FINDINGS_PER_RULE
    assert "30 more matches" in findings[-1].message


def test_broken_rule_is_isolated() -> None:
    def boom(self: PythonRule, pkg: PackageContents) -> list[Finding]:
        raise RuntimeError("bug")

    broken = PythonRule("static.broken", Severity.HIGH, 10, "d", boom)
    findings = Ruleset(rules=[broken, rule()], hash="h").run(pkg_with("danger()"))
    assert [f.rule_id for f in findings] == ["static.engine_rule_error", "static.test"]


def test_family_and_points() -> None:
    f = Finding("diff.new_capability", Severity.HIGH, 20, "m", confidence=0.5)
    assert f.family.value == "diff"
    assert f.points == 10


def test_patterns_compile_with_multiline() -> None:
    assert rule().patterns[0].flags & re.MULTILINE


def test_pattern_rule_file_types_limit_what_is_scanned() -> None:
    rule = PatternRule.from_dict(
        {"id": "static.t", "severity": "low", "weight": 1, "description": "d", "message": "m",
         "patterns": ["danger"], "file_types": ["js", ".sh"]}
    )  # fmt: skip
    pkg = PackageContents(
        files=[PackageFile("a.py", "danger"), PackageFile("b.mjs", "danger"),
               PackageFile("c.sh", "danger")]
    )  # fmt: skip
    assert [f.file_path for f in rule.check(pkg)] == ["b.mjs", "c.sh"]


def test_pattern_rule_rejects_unscanned_file_types() -> None:
    with pytest.raises(ValueError, match="unscanned"):
        PatternRule.from_dict(
            {"id": "static.t", "severity": "low", "weight": 1, "description": "d",
             "message": "m", "patterns": ["x"], "file_types": [".png"]}
        )  # fmt: skip
