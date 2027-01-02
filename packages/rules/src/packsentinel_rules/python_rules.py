"""Rules that need logic beyond a regex. Each registers itself with ``@python_rule``.

Bump ENGINE_VERSION in engine.py whenever behaviour here changes, so the ruleset hash
(and therefore the cache key of every analysis) changes too.
"""

import math
import re
from collections import Counter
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


# Shared indicator: the file can send data over the network.
NETWORK_SEND = re.compile(
    r"require\(\s*['\"`](?:node:)?(?:https?|http2|net|dgram|dns|tls)['\"`]\s*\)"
    r"|\bfrom\s+['\"](?:node:)?(?:https?|http2|net|dgram|dns|tls)['\"]"
    r"|\bfetch\s*\(|\baxios\b|\bXMLHttpRequest\b|\bnew\s+WebSocket\s*\("
    r"|\brequire\(\s*['\"](?:request|got|node-fetch|undici)['\"]\s*\)"
)
ENV_SERIALIZED = re.compile(
    r"JSON\.stringify\(\s*process\.env\s*[,)]"
    r"|JSON\.stringify\(\s*\{\s*\.\.\.\s*process\.env\b"
)
# Copying the environment (``{ ...process.env, X: 1 }``, ``Object.assign({}, process.env)``)
# is how code passes it to a child process, so only walking over every key counts here.
# Bundlers concatenate unrelated modules into one file, so in a large file only a network
# call near the enumeration links the two. shortcut: a padded dropper can split them; the
# finding then stays at low confidence instead of disappearing.
BUNDLE_BYTES = 32 * 1024
NEAR_BYTES = 4 * 1024
ENV_ENUMERATED = re.compile(
    r"Object\.(?:keys|entries|values)\(\s*process\.env\s*\)"
    r"|for\s*\(\s*(?:const|let|var)\s+\w+\s+in\s+process\.env\s*\)"
)


@python_rule(
    "static.env_harvest",
    Severity.HIGH,
    25,
    """
    Collects all environment variables, where CI tokens and cloud keys live. Serialising
    the whole environment (JSON.stringify(process.env)) is reported on its own. Merely
    copying or enumerating it is normal when spawning child processes, so that is only
    reported when the same file can also send data over the network. In a large file
    (usually a bundle of many unrelated modules) a network call far from the enumeration
    counts for little.
    """,
)
def env_harvest(rule: PythonRule, pkg: PackageContents) -> Iterator[Finding]:
    for f in pkg.code_files():
        serialized = ENV_SERIALIZED.search(f.text)
        if serialized:
            yield rule.finding(
                "Serialises the entire environment (all secrets and tokens)",
                file_path=f.path,
                line=f.line_of(serialized.start()),
                evidence=evidence(f.line_text(serialized.start())),
            )
            continue
        enumerated = ENV_ENUMERATED.search(f.text)
        if enumerated and NETWORK_SEND.search(f.text):
            near = len(f.text) <= BUNDLE_BYTES or NETWORK_SEND.search(
                f.text,
                max(0, enumerated.start() - NEAR_BYTES),
                enumerated.end() + NEAR_BYTES,
            )
            yield rule.finding(
                "Collects all environment variables in a file that sends network requests"
                + ("" if near else " (far apart in a large, likely bundled file)"),
                confidence=0.8 if near else 0.3,
                file_path=f.path,
                line=f.line_of(enumerated.start()),
                evidence=evidence(f.line_text(enumerated.start())),
            )


BLOB_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{200,}")
BLOB_ENTROPY_THRESHOLD = 5.0  # bits/char; English text ~4, base64 of random data ~6
BENIGN_BLOB_CONTEXT = re.compile(r"(?:data:[\w/+.-]+;base64,|sourceMappingURL=)\S*$")


def shannon_entropy(text: str) -> float:
    counts = Counter(text)
    total = len(text)
    return -sum(n / total * math.log2(n / total) for n in counts.values())


@python_rule(
    "static.high_entropy_blob",
    Severity.MEDIUM,
    12,
    """
    A long token (200+ characters) with very high entropy, typical of an encrypted or
    base64-encoded payload that is decoded at runtime. Inline source maps and data: URIs
    (bundled images, fonts) are the main legitimate source of such strings and are ignored.
    """,
)
def high_entropy_blob(rule: PythonRule, pkg: PackageContents) -> Iterator[Finding]:
    for f in pkg.code_files():
        for match in BLOB_TOKEN.finditer(f.text):
            prefix = f.text[max(0, match.start() - 80) : match.start()]
            if BENIGN_BLOB_CONTEXT.search(prefix):
                continue
            entropy = shannon_entropy(match.group())
            if entropy >= BLOB_ENTROPY_THRESHOLD:
                yield rule.finding(
                    f"High-entropy blob of {len(match.group())} chars ({entropy:.1f} bits/char)",
                    file_path=f.path,
                    line=f.line_of(match.start()),
                    evidence=evidence(match.group()[:80]),
                )
                break  # one finding per file is enough


DOWNLOAD = re.compile(
    r"\bhttps?\.get\s*\(|\bfetch\s*\(|\baxios\b|\brequire\(\s*['\"](?:request|got|node-fetch)['\"]"
    r"|\b(?:curl|wget)\s+-|Invoke-WebRequest|\bDownloadFile\s*\("
)
MAKE_EXECUTABLE = re.compile(
    r"\bchmod(?:Sync)?\s*\([^)]{0,200}?(?:0o?7[0-7]{2}|0o?5[0-7]{2}|['\"]\+x['\"]|['\"]7[0-7]{2}['\"])"
    r"|\bchmod\s+(?:\+x|7[0-7]{2})\b"
    r"|writeFile(?:Sync)?\s*\([^)]{0,200}?\.(?:exe|scr|dll|bin|sh|ps1)['\"`]"
)
EXECUTE = re.compile(r"\b(?:exec|execFile|spawn|fork)(?:Sync)?\s*\(|Start-Process")


@python_rule(
    "static.binary_dropper",
    Severity.HIGH,
    15,
    """
    One file downloads something, makes it executable (or writes an executable file) and
    runs a process: the shape of a dropper that fetches a second stage. Packages that
    ship prebuilt native binaries legitimately do the same, so confidence is reduced;
    version-diff analysis (M4) separates a new dropper from a long-standing installer.
    """,
)
def binary_dropper(rule: PythonRule, pkg: PackageContents) -> Iterator[Finding]:
    for f in pkg.code_files():
        download = DOWNLOAD.search(f.text)
        make_exec = MAKE_EXECUTABLE.search(f.text)
        if download and make_exec and EXECUTE.search(f.text):
            yield rule.finding(
                "Downloads a file, makes it executable and runs a process",
                confidence=0.6,
                file_path=f.path,
                line=f.line_of(make_exec.start()),
                evidence=evidence(f.line_text(make_exec.start())),
            )


SCRIPT_TARGET = re.compile(
    r"\b(?:node|nodejs)\s+(?:--?[\w-]+(?:=\S+)?\s+)*(?P<js>[\w./@-]+\.(?:c|m)?js)\b"
    r"|\b(?:sh|bash)\s+(?P<sh>[\w./@-]+\.sh)\b"
    r"|\bpython3?\s+(?P<py>[\w./@-]+\.py)\b"
)
INLINE_NODE = re.compile(r"\bnode\s+(?:-e|--eval|-p|--print)\s+(?P<code>.+)$")
CHILD_PROCESS = re.compile(r"\bchild_process\b|\bexecSync\s*\(|\bspawnSync\s*\(")
CAPABILITIES = {
    "network": NETWORK_SEND,
    "process execution": CHILD_PROCESS,
    "environment harvesting": re.compile(f"{ENV_SERIALIZED.pattern}|{ENV_ENUMERATED.pattern}"),
    "dynamic code execution": re.compile(r"\beval\s*\(|\bnew\s+Function\s*\("),
}


def capabilities_of(code: str) -> list[str]:
    return [name for name, pattern in CAPABILITIES.items() if pattern.search(code)]


@python_rule(
    "static.install_script_payload",
    Severity.HIGH,
    25,
    """
    Code that runs automatically at install time (the file an install hook executes, or
    inline `node -e` code) can reach the network, spawn processes, read the whole
    environment or evaluate dynamic code. This combination is the core of most npm
    malware: the user never calls the package, installing it is enough.
    """,
)
def install_script_payload(rule: PythonRule, pkg: PackageContents) -> Iterator[Finding]:
    for hook, command in install_scripts(pkg).items():
        targets: list[tuple[str, str]] = []
        if inline := INLINE_NODE.search(command):
            targets.append(("package.json", inline.group("code")))
        for m in SCRIPT_TARGET.finditer(command):
            path = m.group("js") or m.group("sh") or m.group("py")
            if (script := pkg.file(path)) is not None:
                targets.append((script.path, script.text))
        for path, code in targets:
            caps = capabilities_of(code)
            if caps:
                yield rule.finding(
                    f"{hook} runs code with {', '.join(caps)}",
                    file_path=path,
                    evidence=evidence(f"{hook}: {command}"),
                )


BUILD_OUTPUT_PATH = re.compile(
    r"(?:^|/)(?:dist|build|umd|bundles?|min|vendor|out)/|\.min\.[cm]?js$"
)
MINIFIED_LINE_CHARS = 3000
SMALL_PACKAGE_FILES = 20


@python_rule(
    "static.minified_in_src",
    Severity.LOW,
    3,
    """
    A small package ships a very long single line of code outside the usual build-output
    folders (dist/, build/, *.min.js). Minified code is normal in bundles, but a tiny
    library whose only source is one unreadable line hides its behaviour from reviewers.
    """,
)
def minified_in_src(rule: PythonRule, pkg: PackageContents) -> Iterator[Finding]:
    code = list(pkg.code_files())
    if len(code) > SMALL_PACKAGE_FILES:
        return
    for f in code:
        if BUILD_OUTPUT_PATH.search(f.path):
            continue
        longest = max((len(line) for line in f.text.splitlines()), default=0)
        if longest >= MINIFIED_LINE_CHARS:
            yield rule.finding(
                f"Single line of {longest:,} characters in a small package's source",
                file_path=f.path,
            )


ENCODED_RUNS = (
    (re.compile(r"(?:\\x[0-9a-fA-F]{2}){24,}"), re.compile(r"\\x([0-9a-fA-F]{2})"), 16),
    (re.compile(r"(?:\\u00[0-9a-fA-F]{2}){24,}"), re.compile(r"\\u00([0-9a-fA-F]{2})"), 16),
    (
        re.compile(r"String\.fromCharCode\((?:\s*\d{1,3}\s*,){20,}\s*\d{1,3}"),
        re.compile(r"\d{1,3}"),
        10,
    ),
)
PRINTABLE_SHARE = 0.8


@python_rule(
    "static.encoded_string_run",
    Severity.MEDIUM,
    12,
    """
    Long runs of escaped characters (\\x41\\x42…, \\u0041…) or String.fromCharCode with many
    numeric arguments. These hide strings such as URLs, commands or file paths from
    reviewers and simple scanners. Legitimate code rarely needs dozens in a row. Each run
    is decoded: readable text counts fully, binary data at half weight, and a run of only
    non-ASCII letters (a code-page table, as font and iconv libraries ship) not at all.
    """,
)
def encoded_string_run(rule: PythonRule, pkg: PackageContents) -> Iterator[Finding]:
    for f in pkg.code_files():
        for run, unit, base in ENCODED_RUNS:
            for match in run.finditer(f.text):
                codes = [int(u, base) for u in unit.findall(match.group())]
                printable = sum(32 <= c < 127 for c in codes) / len(codes)
                letters = sum(c > 127 and chr(c).isalpha() for c in codes) / len(codes)
                if printable >= PRINTABLE_SHARE:
                    message, confidence = "Long encoded string (hides readable text)", 1.0
                elif printable == 0 and letters >= PRINTABLE_SHARE:
                    # shortcut: a custom decoder could map letters back to code; its eval
                    # still triggers the dynamic-code rules.
                    continue
                else:
                    message, confidence = "Long encoded string (binary data)", 0.5
                yield rule.finding(
                    message,
                    confidence=confidence,
                    file_path=f.path,
                    line=f.line_of(match.start()),
                    evidence=evidence(f.line_text(match.start())),
                )
