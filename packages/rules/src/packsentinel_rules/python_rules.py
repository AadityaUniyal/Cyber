"""Rules that need logic beyond a regex. Each registers itself with ``@python_rule``.

Bump ENGINE_VERSION in engine.py whenever behaviour here changes, so the ruleset hash
(and therefore the cache key of every analysis) changes too.
"""

import re
from collections.abc import Iterator

from packsentinel_core.domain import Severity
from packsentinel_rules.engine import Finding, PackageContents, PythonRule, evidence, python_rule

INSTALL_HOOKS = ("preinstall", "install", "postinstall")

# Install commands that are common and usually benign (native builds, git hooks). They
# still produce a finding, at lower confidence, because attackers can abuse them too.
KNOWN_BUILD_COMMANDS = re.compile(
    r"^\s*(?:node-gyp(?:-build)?(?:\s+rebuild)?|prebuild-install(?:\s.*)?|node-pre-gyp\s+install"
    r"(?:\s.*)?|husky(?:\s+install)?|patch-package|opencollective(?:-postinstall)?(?:\s.*)?)"
    r"\s*(?:\|\|.*)?$"
)


def install_scripts(pkg: PackageContents) -> dict[str, str]:
    scripts = (pkg.manifest or {}).get("scripts")
    if not isinstance(scripts, dict):
        return {}
    return {k: v for k, v in scripts.items() if k in INSTALL_HOOKS and isinstance(v, str)}


@python_rule(
    "static.install_script",
    Severity.MEDIUM,
    15,
    """
    package.json declares a preinstall, install or postinstall script. These run
    automatically with the user's privileges during `npm install`, and are the most common
    way npm malware executes. Common native-build commands get lower confidence.
    """,
)
def install_script(rule: PythonRule, pkg: PackageContents) -> Iterator[Finding]:
    for hook, command in install_scripts(pkg).items():
        known = bool(KNOWN_BUILD_COMMANDS.match(command))
        yield rule.finding(
            f"{hook} script runs automatically on install"
            + (" (common build tool)" if known else ""),
            confidence=0.3 if known else 1.0,
            file_path="package.json",
            evidence=evidence(f"{hook}: {command}"),
        )
