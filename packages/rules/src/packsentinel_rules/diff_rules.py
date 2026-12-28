"""Version-diff signals (docs/07-detection-engine.md, "Diff signals").

A capability a package has always had says little; the same capability appearing in a
patch release is how most hijacked-package incidents looked (event-stream, ua-parser-js,
coa/rc). These rules compare the analyzed version with the release before it.
"""

from collections.abc import Iterator
from typing import Any

from packsentinel_core.domain import Severity
from packsentinel_core.packages import InvalidPackageRef, SemVer
from packsentinel_rules.context import ContextRule, Snapshot, context_rule
from packsentinel_rules.engine import Finding
from packsentinel_rules.python_rules import NETWORK_SEND, install_scripts

# Static rules whose firing means the package can do something security-relevant.
CAPABILITY_RULES = {
    "static.child_process": "process execution",
    "static.eval_dynamic": "dynamic code execution",
    "static.env_harvest": "environment harvesting",
    "static.sensitive_paths": "credential file access",
    "static.exfil_endpoint": "exfiltration endpoint",
    "static.raw_ip_network": "raw IP networking",
    "static.binary_dropper": "binary download and execution",
}
OBFUSCATION_RULES = frozenset(
    {
        "static.high_entropy_blob",
        "static.encoded_string_run",
        "static.obfuscator_signature",
        "static.minified_in_src",
    }
)
NETWORK = "network access"
SIZE_GROWTH_FACTOR = 3
SIZE_GROWTH_MIN_BYTES = 100_000


def capabilities(snap: Snapshot) -> dict[str, str | None]:
    """Capability -> first file where it shows up."""
    found: dict[str, str | None] = {}
    for f in snap.static:
        cap = CAPABILITY_RULES.get(f.rule_id)
        if cap and f.weight > 0:
            found.setdefault(cap, f.file_path)
    for file in snap.contents.code_files() if snap.contents else ():
        if NETWORK_SEND.search(file.text):
            found.setdefault(NETWORK, file.path)
            break
    return found


def _comparable(prev: Snapshot | None) -> Snapshot | None:
    return prev if prev is not None and prev.contents is not None else None


@context_rule(
    "diff.new_capability",
    Severity.HIGH,
    25,
    """
    A security-relevant capability (network, process execution, env harvesting, credential
    paths, exfiltration endpoints, dynamic code) appears that the previous release did not
    have. The strongest single signal for a hijacked release.
    """,
    needs_previous=True,
)
def new_capability(rule: ContextRule, cur: Snapshot, prev: Snapshot | None) -> Iterator[Finding]:
    base = _comparable(prev)
    if base is None or cur.contents is None:
        return
    before = capabilities(base)
    for cap, path in capabilities(cur).items():
        if cap not in before:
            yield rule.finding(f"New capability since {base.facts.version}: {cap}", file_path=path)


@context_rule(
    "diff.new_install_script",
    Severity.HIGH,
    20,
    """
    An install hook was added, or its command changed, since the previous release. Long-
    standing native-build hooks are normal; a new one in a patch release is not.
    """,
    needs_previous=True,
)
def new_install_script(
    rule: ContextRule, cur: Snapshot, prev: Snapshot | None
) -> Iterator[Finding]:
    base = _comparable(prev)
    if base is None or base.contents is None or cur.contents is None:
        return
    before, after = install_scripts(base.contents), install_scripts(cur.contents)
    for hook, command in after.items():
        if hook not in before:
            change = "added"
        elif before[hook] != command:
            change = "changed"
        else:
            continue
        yield rule.finding(
            f"{hook} script {change} since {base.facts.version}",
            file_path="package.json",
            evidence=f"{hook}: {command}"[:200],
        )


@context_rule(
    "diff.new_obfuscated_file",
    Severity.HIGH,
    15,
    """
    A file shows obfuscation (encoded payloads, obfuscator output, unreadable one-line
    code) that was not there in the previous release.
    """,
    needs_previous=True,
)
def new_obfuscated_file(
    rule: ContextRule, cur: Snapshot, prev: Snapshot | None
) -> Iterator[Finding]:
    base = _comparable(prev)
    if base is None:
        return
    seen_before = {f.file_path for f in base.static if f.rule_id in OBFUSCATION_RULES}
    reported: set[str | None] = set()
    for f in cur.static:
        if f.rule_id in OBFUSCATION_RULES and f.weight > 0:
            if f.file_path in seen_before or f.file_path in reported:
                continue
            reported.add(f.file_path)
            yield rule.finding(
                f"Obfuscated content new since {base.facts.version} ({f.rule_id})",
                file_path=f.file_path,
                line=f.line,
            )


def _dependencies(snap: Snapshot) -> set[str]:
    deps = snap.manifest.get("dependencies")
    return set(deps) if isinstance(deps, dict) else set()


@context_rule(
    "diff.new_dependency",
    Severity.LOW,
    5,
    """
    A runtime dependency was added. Usually routine, but a hijack can hide its payload in a
    freshly published dependency (event-stream added flatmap-stream). Low weight; the new
    dependency gets analyzed on its own.
    """,
    needs_previous=True,
)
def new_dependency(rule: ContextRule, cur: Snapshot, prev: Snapshot | None) -> Iterator[Finding]:
    base = _comparable(prev)
    if base is None or cur.contents is None:
        return
    added = sorted(_dependencies(cur) - _dependencies(base))
    if added:
        yield rule.finding(
            f"{len(added)} new dependenc{'y' if len(added) == 1 else 'ies'} since "
            f"{base.facts.version}",
            file_path="package.json",
            evidence=", ".join(added)[:200],
        )


@context_rule(
    "diff.size_anomaly",
    Severity.MEDIUM,
    8,
    """
    A patch release (same major.minor) is more than 3x larger than the previous one and at
    least 100 kB bigger. Patch releases rarely grow like that; bundled payloads do.
    """,
    needs_previous=True,
)
def size_anomaly(rule: ContextRule, cur: Snapshot, prev: Snapshot | None) -> Iterator[Finding]:
    if prev is None:
        return
    old, new = prev.facts.unpacked_bytes, cur.facts.unpacked_bytes
    if not old or not new:
        return
    try:
        a, b = SemVer.parse(prev.facts.version), SemVer.parse(cur.facts.version)
    except InvalidPackageRef:
        return
    if (a.major, a.minor) != (b.major, b.minor):
        return
    if new > old * SIZE_GROWTH_FACTOR and new - old >= SIZE_GROWTH_MIN_BYTES:
        yield rule.finding(
            f"Patch release grew from {old:,} to {new:,} bytes",
            evidence=f"{prev.facts.version} -> {cur.facts.version}",
        )


def _added_removed(before: set[str], after: set[str]) -> dict[str, list[str]]:
    return {"added": sorted(after - before), "removed": sorted(before - after)}


def summarize_diff(current: Snapshot, previous: Snapshot | None) -> dict[str, Any] | None:
    """What changed since the previous release, for people to read (the dashboard's diff
    view). JSON-serializable; None when there was nothing to compare with."""
    if previous is None or previous.contents is None or current.contents is None:
        return None
    caps_before, caps_after = capabilities(previous), capabilities(current)
    return {
        "baseline_version": previous.facts.version,
        "capabilities": {
            "added": [
                {"name": c, "file": caps_after[c]}
                for c in sorted(caps_after.keys() - caps_before.keys())
            ],
            "removed": sorted(caps_before.keys() - caps_after.keys()),
            "unchanged": sorted(caps_before.keys() & caps_after.keys()),
        },
        "install_scripts": {
            "before": install_scripts(previous.contents),
            "after": install_scripts(current.contents),
        },
        "dependencies": _added_removed(_dependencies(previous), _dependencies(current)),
        "maintainers": _added_removed(
            set(previous.facts.maintainers), set(current.facts.maintainers)
        ),
        "unpacked_bytes": {
            "before": previous.facts.unpacked_bytes,
            "after": current.facts.unpacked_bytes,
        },
        "provenance": {
            "before": previous.facts.has_provenance,
            "after": current.facts.has_provenance,
        },
    }
