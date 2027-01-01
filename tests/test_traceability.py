"""The threat model's evidence must exist: docs/13 names tests and files as proof that each
control is in place. This fails when one is renamed or deleted, so the page cannot quietly
go stale, and when a threat in docs/10 has no verification row."""

import os
import re
from functools import cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", ".venv", "node_modules", ".next", "__pycache__", ".claude"}
FILE_EXTENSIONS = (".py", ".ts", ".tsx", ".mjs", ".yml", ".yaml")


def _rows(doc: str) -> dict[str, list[str]]:
    rows: dict[str, list[str]] = {}
    for line in (ROOT / "docs" / doc).read_text(encoding="utf-8").splitlines():
        match = re.match(r"\| (T\d+) \|", line)
        if match:
            rows[match.group(1)] = [c.strip() for c in line.strip().strip("|").split("|")]
    return rows


@cache
def _files() -> list[Path]:
    out: list[Path] = []
    for folder, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]  # prune, don't descend
        out += [Path(folder) / f for f in files]
    return out


@cache
def _python_tests() -> set[str]:
    names: set[str] = set()
    for path in _files():
        if path.suffix == ".py" and path.name.startswith("test_"):
            text = path.read_text(encoding="utf-8", errors="replace")
            names.update(re.findall(r"^(?:async )?def (test_\w+)", text, re.MULTILINE))
    return names


def _cited(cell: str) -> list[str]:
    return re.findall(r"`([^`]+)`", cell)


def test_every_threat_has_a_verification_row() -> None:
    assert set(_rows("10-threat-model.md")) == set(_rows("13-security-verification.md"))


def test_cited_tests_exist() -> None:
    known = _python_tests()
    missing = [
        (tid, name)
        for tid, cells in _rows("13-security-verification.md").items()
        for name in _cited(cells[3])
        if re.fullmatch(r"test_\w+", name) and name not in known
    ]
    assert missing == []


def test_cited_files_exist() -> None:
    names = {p.name for p in _files()}
    rels = {p.relative_to(ROOT).as_posix() for p in _files()}
    missing = [
        (tid, ref)
        for tid, cells in _rows("13-security-verification.md").items()
        for ref in _cited(cells[3])
        if ref.endswith(FILE_EXTENSIONS)
        and Path(ref).name not in names
        and not any(r.endswith(ref) for r in rels)
    ]
    assert missing == []


def _is_test_or_ci_job(ref: str) -> bool:
    workflows = {p.name for p in _files() if ".github" in p.parts and "workflows" in p.parts}
    return bool(
        re.fullmatch(r"test_\w+", ref)
        or re.search(r"\.test\.tsx?$|test_\w+\.py$", ref)
        or Path(ref).name in workflows
    )


def test_verified_threats_cite_a_test_or_ci_job() -> None:
    unproven = [
        tid
        for tid, cells in _rows("13-security-verification.md").items()
        if cells[2] == "Verified" and not any(_is_test_or_ci_job(ref) for ref in _cited(cells[3]))
    ]
    assert unproven == []
