"""Run every rule family over a version and, if available, its previous release."""

from datetime import timedelta

from packsentinel_core.domain import Severity
from packsentinel_rules.context import CONTEXT_RULES, Snapshot, VersionFacts
from packsentinel_rules.engine import MAX_FINDINGS_PER_RULE, Finding, PackageContents, Ruleset

# A tarball that tries path traversal, links or a decompression bomb has no innocent use
# on npm, where the CLI builds archives. It is enough on its own to block the version.
UNSAFE_ARCHIVE_RULE = "static.unsafe_archive"
UNSAFE_ARCHIVE_WEIGHT = 70

ESTABLISHED_RULE = "meta.established_package"
ESTABLISHED_WEIGHT = -15
ESTABLISHED_AGE = timedelta(days=365)
# Any of these means "something changed hands or changed shape": no benefit of the doubt.
CHANGE_SIGNALS = frozenset(
    {
        "meta.maintainer_change",
        "meta.provenance_dropped",
        "meta.version_jump",
        "diff.new_capability",
        "diff.new_install_script",
        "diff.new_obfuscated_file",
        "diff.size_anomaly",
    }
)


def snapshot(facts: VersionFacts, contents: PackageContents | None, ruleset: Ruleset) -> Snapshot:
    return Snapshot(facts, contents, ruleset.run(contents) if contents is not None else [])


def established_package(
    current: Snapshot, previous: Snapshot | None, findings: list[Finding]
) -> Finding | None:
    """Dampener: a package with a year of history whose new release changes nothing that
    matters. Lets long-standing behavior (an installer that always downloaded a binary)
    score lower than the same behavior appearing for the first time."""
    if previous is None or previous.contents is None or current.contents is None:
        return None
    created, published = current.facts.package_created_at, current.facts.published_at
    if not created or not published or published - created < ESTABLISHED_AGE:
        return None
    if any(f.rule_id in CHANGE_SIGNALS and f.weight > 0 for f in findings):
        return None
    years = (published - created).days // 365
    return Finding(
        ESTABLISHED_RULE,
        Severity.INFO,
        ESTABLISHED_WEIGHT,
        f"Established package ({years}+ years) and nothing risky changed since "
        f"{previous.facts.version}",
    )


def evaluate(current: Snapshot, previous: Snapshot | None) -> list[Finding]:
    """All findings for ``current``: its static findings plus metadata and diff signals."""
    findings = list(current.static)
    for rule in CONTEXT_RULES:
        try:
            produced = list(rule.check(current, previous))
        except Exception as exc:  # same isolation as static rules
            findings.append(
                Finding("static.engine_rule_error", Severity.INFO, 0,
                        f"rule {rule.id} failed: {exc.__class__.__name__}")
            )  # fmt: skip
            continue
        findings.extend(produced[:MAX_FINDINGS_PER_RULE])
    if dampener := established_package(current, previous, findings):
        findings.append(dampener)
    return findings
