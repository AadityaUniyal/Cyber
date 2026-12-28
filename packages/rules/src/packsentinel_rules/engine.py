"""Rule engine: loads package files, runs pattern and Python rules, returns findings.

Package content is untrusted. The engine reads only already-extracted files (see the
worker's safe extractor), caps the size of what it scans, never executes anything, and
isolates rule failures so one buggy rule cannot hide the findings of the others.
"""

import hashlib
import json
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path, PurePosixPath
from typing import Any, Protocol

import yaml

from packsentinel_core.domain import Severity, SignalFamily

ENGINE_VERSION = "0.2.0"
# Stored on every analysis; with the ruleset hash it says which code produced a result.
ANALYZER_VERSION = f"engine-{ENGINE_VERSION}"

JS_SUFFIXES = frozenset({".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts"})
SCANNED_SUFFIXES = frozenset(
    {".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".sh", ".ps1", ".bat", ".cmd", ".py"}
)
MAX_SCANNED_FILE_BYTES = 2 * 1024 * 1024
MAX_FINDINGS_PER_RULE = 20
EVIDENCE_MAX_CHARS = 200


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    weight: int
    message: str
    confidence: float = 1.0
    file_path: str | None = None
    line: int | None = None
    evidence: str | None = None

    @property
    def family(self) -> SignalFamily:
        return SignalFamily(self.rule_id.split(".", 1)[0])

    @property
    def points(self) -> float:
        return self.weight * self.confidence


@dataclass(frozen=True)
class PackageFile:
    path: str  # relative to the package root, POSIX, e.g. "lib/index.js"
    text: str

    @property
    def suffix(self) -> str:
        return PurePosixPath(self.path).suffix.lower()

    def line_of(self, offset: int) -> int:
        return self.text.count("\n", 0, offset) + 1

    def line_text(self, offset: int) -> str:
        start = self.text.rfind("\n", 0, offset) + 1
        end = self.text.find("\n", offset)
        return self.text[start : end if end != -1 else len(self.text)]


@dataclass
class PackageContents:
    files: list[PackageFile] = field(default_factory=list)
    manifest: dict[str, Any] | None = None
    skipped: list[str] = field(default_factory=list)  # too large or binary

    def file(self, path: str) -> PackageFile | None:
        wanted = PurePosixPath(path.removeprefix("./")).as_posix()
        return next((f for f in self.files if f.path == wanted), None)

    def code_files(self) -> Iterator[PackageFile]:
        return (f for f in self.files if f.suffix in SCANNED_SUFFIXES)


def evidence(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= EVIDENCE_MAX_CHARS else text[: EVIDENCE_MAX_CHARS - 1] + "…"


def load_package(root: Path) -> PackageContents:
    """Read an extracted package. npm tarballs wrap everything in one top-level folder
    (usually ``package/``); paths are reported relative to it."""
    entries = [p for p in root.iterdir()]
    base = entries[0] if len(entries) == 1 and entries[0].is_dir() else root
    contents = PackageContents()
    for path in sorted(p for p in base.rglob("*") if p.is_file() and not p.is_symlink()):
        rel = path.relative_to(base).as_posix()
        is_manifest = rel == "package.json"
        if path.suffix.lower() not in SCANNED_SUFFIXES and not is_manifest:
            continue
        if path.stat().st_size > MAX_SCANNED_FILE_BYTES:
            contents.skipped.append(rel)
            continue
        raw = path.read_bytes()
        if b"\x00" in raw[:8192]:
            contents.skipped.append(rel)
            continue
        text = raw.decode("utf-8", errors="replace")
        if is_manifest:
            try:
                manifest = json.loads(text)
            except ValueError:
                manifest = None
            contents.manifest = manifest if isinstance(manifest, dict) else None
        contents.files.append(PackageFile(rel, text))
    return contents


class Rule(Protocol):
    # Read-only properties so frozen dataclasses satisfy the protocol.
    @property
    def id(self) -> str: ...
    @property
    def severity(self) -> Severity: ...
    @property
    def weight(self) -> int: ...
    @property
    def description(self) -> str: ...

    def check(self, pkg: PackageContents) -> Iterable[Finding]: ...


# --------------------------------------------------------------------------- pattern rules
@dataclass(frozen=True)
class PatternRule:
    """A rule defined in YAML: regexes matched against code files."""

    id: str
    severity: Severity
    weight: int
    description: str
    message: str
    patterns: tuple[re.Pattern[str], ...]
    exclude_line: tuple[re.Pattern[str], ...] = ()
    min_matches: int = 1  # per file; >1 turns many weak hits into one finding
    confidence: float = 1.0
    file_types: frozenset[str] | None = None  # suffixes to scan; None = every code file

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PatternRule":
        file_types = data.get("file_types")
        if file_types is not None:
            # "js" is shorthand for every JavaScript/TypeScript suffix.
            expanded = {s for t in file_types for s in (JS_SUFFIXES if t == "js" else {t})}
            unknown = expanded - SCANNED_SUFFIXES
            if unknown:
                raise ValueError(f"{data['id']}: unscanned file types {sorted(unknown)}")
        flags = re.MULTILINE | (re.IGNORECASE if data.get("ignore_case") else 0)
        return cls(
            id=data["id"],
            severity=Severity(data["severity"]),
            weight=int(data["weight"]),
            description=data["description"].strip(),
            message=data["message"],
            patterns=tuple(re.compile(p, flags) for p in data["patterns"]),
            exclude_line=tuple(re.compile(p, flags) for p in data.get("exclude_line", [])),
            min_matches=int(data.get("min_matches", 1)),
            confidence=float(data.get("confidence", 1.0)),
            file_types=frozenset(expanded) if file_types is not None else None,
        )

    def _excluded(self, line: str) -> bool:
        return any(p.search(line) for p in self.exclude_line)

    def check(self, pkg: PackageContents) -> Iterator[Finding]:
        for f in pkg.code_files():
            if self.file_types is not None and f.suffix not in self.file_types:
                continue
            hits = [
                m
                for p in self.patterns
                for m in p.finditer(f.text)
                if not self._excluded(f.line_text(m.start()))
            ]
            if len(hits) < self.min_matches:
                continue
            hits.sort(key=lambda m: m.start())
            if self.min_matches > 1:
                first = hits[0]
                yield Finding(
                    self.id, self.severity, self.weight,
                    f"{self.message} ({len(hits)} occurrences)", self.confidence,
                    f.path, f.line_of(first.start()), evidence(f.line_text(first.start())),
                )  # fmt: skip
                continue
            for m in hits:
                yield Finding(
                    self.id, self.severity, self.weight, self.message, self.confidence,
                    f.path, f.line_of(m.start()), evidence(f.line_text(m.start())),
                )  # fmt: skip


# --------------------------------------------------------------------------- python rules
@dataclass(frozen=True)
class PythonRule:
    id: str
    severity: Severity
    weight: int
    description: str
    func: Callable[["PythonRule", PackageContents], Iterable[Finding]]

    def check(self, pkg: PackageContents) -> Iterable[Finding]:
        return self.func(self, pkg)

    def finding(self, message: str, **kwargs: Any) -> Finding:
        return Finding(self.id, self.severity, self.weight, message, **kwargs)


PYTHON_RULES: list[PythonRule] = []


def python_rule(
    rule_id: str, severity: Severity, weight: int, description: str
) -> Callable[[Callable[[PythonRule, PackageContents], Iterable[Finding]]], PythonRule]:
    def register(func: Callable[[PythonRule, PackageContents], Iterable[Finding]]) -> PythonRule:
        rule = PythonRule(rule_id, severity, weight, description.strip(), func)
        PYTHON_RULES.append(rule)
        return rule

    return register


# --------------------------------------------------------------------------- ruleset
@dataclass
class Ruleset:
    rules: list[Rule]
    hash: str

    def get(self, rule_id: str) -> Rule:
        return next(r for r in self.rules if r.id == rule_id)

    def run(self, pkg: PackageContents, only: Iterable[str] | None = None) -> list[Finding]:
        wanted = set(only) if only is not None else None
        findings: list[Finding] = []
        for rule in self.rules:
            if wanted is not None and rule.id not in wanted:
                continue
            try:
                produced = list(rule.check(pkg))
            except Exception as exc:  # a broken rule must not hide other findings
                findings.append(
                    Finding("static.engine_rule_error", Severity.INFO, 0,
                            f"rule {rule.id} failed: {exc.__class__.__name__}")
                )  # fmt: skip
                continue
            findings.extend(produced[:MAX_FINDINGS_PER_RULE])
            if len(produced) > MAX_FINDINGS_PER_RULE:
                findings.append(
                    Finding(rule.id, Severity.INFO, 0,
                            f"{len(produced) - MAX_FINDINGS_PER_RULE} more matches not shown")
                )  # fmt: skip
        return findings


def _yaml_rules() -> list[str]:
    base = resources.files("packsentinel_rules") / "data"
    return [
        item.read_text(encoding="utf-8")
        for family_dir in sorted(base.iterdir(), key=lambda p: p.name)
        if family_dir.is_dir()
        for item in sorted(family_dir.iterdir(), key=lambda p: p.name)
        if item.name.endswith(".yaml")
    ]


def _fingerprint() -> str:
    """Hash of everything that decides what the rules say: engine version, every module
    and every data file (YAML rules, name lists). Any edit triggers re-analysis."""
    root = resources.files("packsentinel_rules")
    digest = hashlib.sha256(f"engine:{ENGINE_VERSION}".encode())
    pending = [("", root)]
    entries = []
    while pending:
        prefix, folder = pending.pop()
        for item in folder.iterdir():
            name = f"{prefix}{item.name}"
            if item.is_dir():
                if item.name != "__pycache__":
                    pending.append((name + "/", item))
            elif item.name.endswith((".py", ".yaml", ".txt")):
                entries.append((name, item.read_bytes()))
    for name, data in sorted(entries):
        digest.update(name.encode() + b"\0" + data + b"\0")
    return digest.hexdigest()


def load_ruleset() -> Ruleset:
    # Importing these modules registers their rules (PYTHON_RULES, CONTEXT_RULES).
    from packsentinel_rules import diff_rules, meta_rules, python_rules  # noqa: F401

    rules: list[Rule] = [PatternRule.from_dict(yaml.safe_load(text)) for text in _yaml_rules()]
    rules.extend(PYTHON_RULES)
    ids = [r.id for r in rules]
    duplicates = {i for i in ids if ids.count(i) > 1}
    if duplicates:
        raise ValueError(f"duplicate rule ids: {sorted(duplicates)}")
    return Ruleset(rules=sorted(rules, key=lambda r: r.id), hash=_fingerprint())
