"""Metadata signals (docs/07-detection-engine.md, "Metadata signals")."""

import re
from collections.abc import Iterator
from datetime import timedelta

from packsentinel_core.domain import Severity
from packsentinel_core.packages import InvalidPackageRef, SemVer
from packsentinel_rules.context import ContextRule, Snapshot, context_rule
from packsentinel_rules.engine import Finding
from packsentinel_rules.typosquat import find_lookalike

NEW_PACKAGE_WINDOW = timedelta(days=7)
VERSION_JUMP_MAJORS = 10
DEPENDENCY_CONFUSION_MAJOR = 90


@context_rule(
    "meta.new_package",
    Severity.LOW,
    8,
    """
    The version was published within 7 days of the package's first release. Most malicious
    packages are removed within days, so nearly all of them are young; most young packages
    are still benign, hence the low weight. Measured at publish time, not analysis time, so
    the result does not change when the same version is analyzed again later.
    """,
)
def new_package(rule: ContextRule, cur: Snapshot, prev: Snapshot | None) -> Iterator[Finding]:
    created, published = cur.facts.package_created_at, cur.facts.published_at
    if created and published and published - created < NEW_PACKAGE_WINDOW:
        age = published - created
        yield rule.finding(
            f"Published {age.days} day(s) after the package was created",
            evidence=f"created {created:%Y-%m-%d}, this version {published:%Y-%m-%d}",
        )


@context_rule(
    "meta.typosquat",
    Severity.HIGH,
    20,
    """
    The name is one edit or adjacent swap away from a popular package, or equal to one
    apart from separators, a node- prefix or a js suffix (crossenv vs cross-env). Users
    install these by mistyping. The popular list is a hand-curated seed, not a ranked
    top-N, so recall is limited to the names it contains.
    """,
)
def typosquat(rule: ContextRule, cur: Snapshot, prev: Snapshot | None) -> Iterator[Finding]:
    match = find_lookalike(cur.facts.name)
    if match:
        yield rule.finding(
            f"Name looks like the popular package '{match.target}' ({match.reason})",
            confidence=0.7,
            evidence=f"{cur.facts.name} ~ {match.target}",
        )


@context_rule(
    "meta.maintainer_change",
    Severity.HIGH,
    20,
    """
    Someone who did not maintain the previous release can now publish. Account takeovers
    and handovers to a new owner (event-stream, 2018) look like this. Full replacement of
    the maintainer list counts more than an added co-maintainer.
    """,
    needs_previous=True,
)
def maintainer_change(rule: ContextRule, cur: Snapshot, prev: Snapshot | None) -> Iterator[Finding]:
    if prev is None:
        return
    before, after = set(prev.facts.maintainers), set(cur.facts.maintainers)
    added = sorted(after - before)
    if before and added:
        replaced = not (before & after)
        yield rule.finding(
            ("Maintainers replaced" if replaced else "New maintainer added")
            + f" since {prev.facts.version}: {', '.join(added)}",
            confidence=1.0 if replaced else 0.6,
            evidence=f"before: {', '.join(sorted(before))}"[:200],
        )


@context_rule(
    "meta.provenance_dropped",
    Severity.HIGH,
    25,
    """
    The previous release was published with npm provenance (built and signed by CI) and
    this one was not. A stolen publish token used from an attacker's machine cannot produce
    provenance, so losing it is a strong takeover signal.
    """,
    needs_previous=True,
)
def provenance_dropped(
    rule: ContextRule, cur: Snapshot, prev: Snapshot | None
) -> Iterator[Finding]:
    if prev is None:
        return
    if prev.facts.has_provenance and cur.facts.has_provenance is False:
        yield rule.finding(f"{prev.facts.version} had provenance; this version does not")


@context_rule(
    "meta.provenance_invalid",
    Severity.HIGH,
    30,
    """
    The version carries a provenance bundle, but it does not verify: the Sigstore
    signature, certificate chain or transparency-log entry is wrong, it was not signed by a
    CI workflow, or the signed digest is not the tarball the registry serves. Genuine npm
    provenance always verifies, so this points to forged or swapped evidence.
    """,
)
def provenance_invalid(
    rule: ContextRule, cur: Snapshot, prev: Snapshot | None
) -> Iterator[Finding]:
    if cur.facts.provenance_status == "invalid":
        yield rule.finding("the provenance bundle failed verification")


def repo_key(value: object) -> str | None:
    """Comparable form of a repository reference: "github.com/owner/repo", lower case.

    Accepts package.json forms (``owner/repo``, ``github:owner/repo``, ``git+https://…``,
    ``git@host:owner/repo.git``, an object with ``url``) and certificate URIs.
    """
    if isinstance(value, dict):
        value = value.get("url")
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().lower()
    for prefix, host in (("github:", "github.com/"), ("gitlab:", "gitlab.com/")):
        if text.startswith(prefix):
            text = host + text[len(prefix) :]
    text = re.sub(r"^git\+", "", text)
    text = re.sub(r"^[a-z]+://", "", text)  # https://, git://, ssh://
    text = re.sub(r"^[^@/]+@", "", text)  # git@
    text = text.replace(":", "/", 1) if re.match(r"^[^/]+:[^/0-9]", text) else text
    if re.fullmatch(r"[\w.-]+/[\w.-]+", text):  # npm shorthand means GitHub
        text = "github.com/" + text
    parts = [p for p in text.split("/") if p]
    if "-" in parts:  # GitLab web paths: group/project/-/tree/main
        parts = parts[: parts.index("-")]
    if len(parts) < 3:
        return None
    path = parts[1:3] if parts[0] == "github.com" else parts[1:]
    path[-1] = path[-1].removesuffix(".git")
    return "/".join([parts[0], *path])


@context_rule(
    "meta.provenance_repo_mismatch",
    Severity.HIGH,
    20,
    """
    Verified provenance says the version was built from one repository while package.json
    names another. Anyone can publish with provenance from a repository they control, so
    a lookalike can borrow a popular project's repository link; the signing certificate
    tells which repository actually built it.
    """,
)
def provenance_repo_mismatch(
    rule: ContextRule, cur: Snapshot, prev: Snapshot | None
) -> Iterator[Finding]:
    if cur.facts.provenance_status != "verified" or cur.contents is None:
        return
    built, claimed = repo_key(cur.facts.provenance_repo), repo_key(cur.manifest.get("repository"))
    if built and claimed and built != claimed:
        yield rule.finding(
            f"built from {built}, but package.json names {claimed}", file_path="package.json"
        )


def _major(version: str) -> int | None:
    try:
        return SemVer.parse(version).major
    except InvalidPackageRef:
        return None


@context_rule(
    "meta.version_jump",
    Severity.MEDIUM,
    15,
    """
    The major version leaps by 10 or more, or a first release starts at 90.0.0 or above.
    Dependency-confusion attacks publish a huge version number so that it wins over the
    private package with the same name.
    """,
)
def version_jump(rule: ContextRule, cur: Snapshot, prev: Snapshot | None) -> Iterator[Finding]:
    major = _major(cur.facts.version)
    if major is None:
        return
    if prev is not None:
        prev_major = _major(prev.facts.version)
        if prev_major is not None and major - prev_major >= VERSION_JUMP_MAJORS:
            yield rule.finding(
                f"Major version jumps from {prev.facts.version} to {cur.facts.version}"
            )
    elif major >= DEPENDENCY_CONFUSION_MAJOR:
        yield rule.finding(f"First release is already version {cur.facts.version}")


@context_rule(
    "meta.no_repository",
    Severity.LOW,
    5,
    """
    package.json names no source repository, so there is nothing to compare the published
    code against. Common in small hobby packages, hence the low weight.
    """,
)
def no_repository(rule: ContextRule, cur: Snapshot, prev: Snapshot | None) -> Iterator[Finding]:
    if cur.contents is None:
        return
    repo = cur.manifest.get("repository")
    url = repo.get("url") if isinstance(repo, dict) else repo
    if not isinstance(url, str) or not url.strip():
        yield rule.finding("package.json has no repository field", file_path="package.json")
