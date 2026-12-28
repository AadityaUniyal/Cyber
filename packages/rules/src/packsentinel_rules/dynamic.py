"""Dynamic signals: what a package did when it was installed and imported in the sandbox.

The sandbox (sandbox/npm) records two things:

* ``trace.log``: ``strace -f`` output for ``execve``, ``open``/``openat`` and ``connect``.
* ``events.jsonl``: what the network sinkhole saw, one JSON object per line:
  ``{"kind": "dns", "name": "..."}`` or
  ``{"kind": "tcp", "port": 443, "tls": true, "data": "<base64>"}``.

The sandbox environment is seeded with honeytokens: fresh, fake credentials in environment
variables and in the files a credential stealer looks for. Legitimate packages have no
reason to read them, let alone send them anywhere, so finding one in the sinkhole's
traffic is close to a certain indicator (docs/07-detection-engine.md).

Everything here is a pure function over those two files, so it is tested without Docker.
"""

import base64
import binascii
import json
import re
import secrets
import string
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from urllib.parse import unquote_to_bytes

from packsentinel_core.domain import Severity
from packsentinel_rules.engine import Finding

SANDBOX_HOME = "/home/node"
APP_DIR = "/sandbox/app"  # where the package is installed
# Writes here are expected during an install.
WRITABLE_PREFIXES = (
    APP_DIR,
    "/tmp/",  # noqa: S108 - a path inside the sandbox, not a temp file used here
    f"{SANDBOX_HOME}/.npm/",
    f"{SANDBOX_HOME}/.cache/",
    "/dev/",
)
HONEY_FILES = (
    f"{SANDBOX_HOME}/.npmrc",
    f"{SANDBOX_HOME}/.aws/credentials",
    f"{SANDBOX_HOME}/.ssh/id_ed25519",
    f"{SANDBOX_HOME}/.config/gh/hosts.yml",
)
PERSISTENCE_PATHS = (
    f"{SANDBOX_HOME}/.bashrc",
    f"{SANDBOX_HOME}/.profile",
    f"{SANDBOX_HOME}/.bash_profile",
    f"{SANDBOX_HOME}/.zshrc",
    f"{SANDBOX_HOME}/.config/systemd/",
    f"{SANDBOX_HOME}/.config/autostart/",
    "/etc/cron",
    "/var/spool/cron",
    "/etc/profile.d/",
    "/etc/systemd/",
)
# Binaries an ordinary install runs: npm itself, lifecycle scripts through sh, and the
# native-addon toolchain. Anything else (curl, wget, nc, python, base64...) is reported.
EXPECTED_BINARIES = frozenset(
    {"node", "npm", "npx", "sh", "dash", "node-gyp", "make", "cc", "gcc", "g++", "c++",
     "ld", "as", "cc1", "cc1plus", "collect2", "uname", "env"}
)  # fmt: skip

MAX_EVIDENCE = 200

RULES = {
    "dyn.honeytoken_exfil": (Severity.CRITICAL, 70),
    "dyn.honeytoken_access": (Severity.HIGH, 30),
    "dyn.persistence": (Severity.CRITICAL, 40),
    "dyn.network_egress": (Severity.HIGH, 20),
    "dyn.process_spawn": (Severity.MEDIUM, 15),
    "dyn.file_write_outside": (Severity.MEDIUM, 10),
}
DESCRIPTIONS = {
    "dyn.honeytoken_exfil": "A planted fake credential left the sandbox: its value (raw, "
    "URL-, base64- or hex-encoded) appeared in network traffic or a DNS name caught by the "
    "sinkhole. Legitimate packages never do this.",
    "dyn.honeytoken_access": "The package opened a planted credential file (~/.npmrc, "
    "~/.aws/credentials, an SSH key or the GitHub CLI token file) during install or import.",
    "dyn.persistence": "The package wrote to a shell start-up file, cron or a systemd or "
    "autostart unit: a way to run again after the install finishes.",
    "dyn.network_egress": "The package looked up a host name or opened a network "
    "connection during install or import. The sandbox has no real network: every attempt "
    "lands in the sinkhole and is recorded.",
    "dyn.process_spawn": "The package started a program an ordinary install does not need, "
    "such as curl, wget, nc, python or base64.",
    "dyn.file_write_outside": "The package wrote files outside its own directory, the npm "
    "cache and /tmp.",
}


# ----------------------------------------------------------------------------- honeytokens
def _rand(alphabet: str, n: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def make_honeytokens() -> dict[str, str]:
    """Fresh fake credentials for one run, shaped like the real thing.

    Generated per run, so a package cannot recognize them, and never committed, so secret
    scanners never see them in the repository.
    """
    upper, alnum = string.ascii_uppercase + string.digits, string.ascii_letters + string.digits
    return {
        "AWS_ACCESS_KEY_ID": "AKIA" + _rand(upper, 16),
        "AWS_SECRET_ACCESS_KEY": _rand(alnum + "/+", 40),
        "NPM_TOKEN": "npm_" + _rand(alnum, 36),
        "GITHUB_TOKEN": "ghp_" + _rand(alnum, 36),
    }


# ----------------------------------------------------------------------------- parsing
@dataclass(frozen=True)
class Exec:
    path: str
    argv: tuple[str, ...]


@dataclass(frozen=True)
class Open:
    path: str
    write: bool


@dataclass(frozen=True)
class Connect:
    family: str
    address: str
    port: int | None


@dataclass
class DynamicTrace:
    execs: list[Exec] = field(default_factory=list)
    opens: list[Open] = field(default_factory=list)
    connects: list[Connect] = field(default_factory=list)
    dns: list[str] = field(default_factory=list)
    payloads: list[bytes] = field(default_factory=list)


_PID = r"^(?:\[pid\s+\d+\]\s+|\d+\s+)?(?:\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+)?"
_EXECVE = re.compile(_PID + r'execve\("((?:[^"\\]|\\.)*)", \[(.*?)\](?:, .*)?\) = 0')
_OPEN = re.compile(
    _PID + r'(?:openat\([^,]+, |open\()"((?:[^"\\]|\\.)*)", ([A-Z_|]+)(?:, \d+)?\) = (\d+)'
)
_CONNECT = re.compile(
    _PID + r"connect\(\d+, \{sa_family=(AF_INET6?|AF_UNIX)(.*?)\}, \d+\) = (?:0|-1 EINPROGRESS)"
)
_ARG = re.compile(r'"((?:[^"\\]|\\.)*)"')
_PORT = re.compile(r"sin6?_port=htons\((\d+)\)")
_ADDR = re.compile(r'inet_(?:addr|pton)\((?:AF_INET6, )?"([^"]+)"')


def _unescape(text: str) -> str:
    try:
        return text.encode("latin-1", "backslashreplace").decode("unicode_escape")
    except UnicodeDecodeError:
        return text


def parse_strace(text: str) -> DynamicTrace:
    trace = DynamicTrace()
    for line in text.splitlines():
        if m := _EXECVE.search(line):
            argv = tuple(_unescape(a) for a in _ARG.findall(m.group(2)))
            trace.execs.append(Exec(_unescape(m.group(1)), argv))
        elif m := _OPEN.search(line):
            flags = m.group(2)
            write = any(f in flags for f in ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC"))
            trace.opens.append(Open(_unescape(m.group(1)), write))
        elif m := _CONNECT.search(line):
            family, rest = m.group(1), m.group(2)
            port = _PORT.search(rest)
            addr = _ADDR.search(rest)
            trace.connects.append(
                Connect(family, addr.group(1) if addr else "", int(port.group(1)) if port else None)
            )
    return trace


def add_sinkhole_events(trace: DynamicTrace, text: str) -> DynamicTrace:
    for line in text.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict):
            continue
        if event.get("kind") == "dns" and isinstance(event.get("name"), str):
            trace.dns.append(event["name"].rstrip(".").lower())
        elif event.get("kind") == "tcp" and isinstance(event.get("data"), str):
            try:
                trace.payloads.append(base64.b64decode(event["data"], validate=True))
            except binascii.Error:
                continue
    return trace


# ----------------------------------------------------------------------------- rules
_B64_RUN = re.compile(rb"[A-Za-z0-9+/_-]{16,}={0,2}")
_HEX_RUN = re.compile(rb"(?:[0-9a-fA-F]{2}){8,}")


def _decodings(blob: bytes) -> Iterable[bytes]:
    """The blob as sent, plus the encodings exfiltration code commonly hides behind."""
    yield blob
    yield unquote_to_bytes(blob)
    for run in _B64_RUN.findall(blob):
        for decode in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                yield decode(run + b"=" * (-len(run) % 4))
            except (binascii.Error, ValueError):
                continue
    for run in _HEX_RUN.findall(blob):
        yield bytes.fromhex(run.decode())


def _finding(rule_id: str, message: str, evidence: str | None = None) -> Finding:
    severity, weight = RULES[rule_id]
    if evidence and len(evidence) > MAX_EVIDENCE:
        evidence = evidence[: MAX_EVIDENCE - 1] + "…"
    return Finding(rule_id, severity, weight, message, evidence=evidence)


def _redact(value: str) -> str:
    return value[:4] + "…" if len(value) > 4 else "…"


def _is_under(path: str, prefixes: Iterable[str]) -> bool:
    return any(path == p.rstrip("/") or path.startswith(p) for p in prefixes)


def evaluate_dynamic(trace: DynamicTrace, honeytokens: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []

    leaked = []
    channels = [*trace.payloads, *(name.encode() for name in trace.dns)]
    for name, value in honeytokens.items():
        needle = value.encode()
        variants = {needle, needle.lower()}
        if any(v in d or v in d.lower() for blob in channels for d in _decodings(blob)
               for v in variants):  # fmt: skip
            leaked.append(name)
    if leaked:
        findings.append(
            _finding(
                "dyn.honeytoken_exfil",
                f"Sent planted credentials out of the sandbox: {', '.join(sorted(leaked))}",
                evidence=", ".join(f"{n}={_redact(honeytokens[n])}" for n in sorted(leaked)),
            )
        )

    read = sorted({o.path for o in trace.opens if o.path in HONEY_FILES})
    if read:
        findings.append(
            _finding("dyn.honeytoken_access", "Opened planted credential files", ", ".join(read))
        )

    persisted = sorted(
        {o.path for o in trace.opens if o.write and _is_under(o.path, PERSISTENCE_PATHS)}
    )
    if persisted:
        findings.append(
            _finding(
                "dyn.persistence", "Wrote to start-up or scheduler files", ", ".join(persisted)
            )
        )

    remote = [c for c in trace.connects if c.family != "AF_UNIX"]
    # A payload the sinkhole received is egress even if the trace missed the connect.
    if trace.dns or remote or trace.payloads:
        targets = sorted(set(trace.dns)) or sorted({f"{c.address}:{c.port}" for c in remote})
        findings.append(
            _finding(
                "dyn.network_egress",
                f"Tried to reach the network ({len(trace.dns)} lookups, {len(remote)} "
                f"connections, {len(trace.payloads)} payloads received by the sinkhole)",
                ", ".join(targets[:10]) or None,
            )
        )

    unexpected = []
    for e in trace.execs:
        binary = PurePosixPath(e.path).name
        if binary not in EXPECTED_BINARIES:
            unexpected.append(" ".join(e.argv) or e.path)
    if unexpected:
        findings.append(
            _finding(
                "dyn.process_spawn",
                f"Started {len(unexpected)} unexpected program(s)",
                "; ".join(dict.fromkeys(unexpected))[:MAX_EVIDENCE],
            )
        )

    outside = sorted(
        {o.path for o in trace.opens if o.write and not _is_under(o.path, WRITABLE_PREFIXES)}
        - set(persisted)
    )
    if outside:
        findings.append(
            _finding(
                "dyn.file_write_outside", "Wrote files outside the package", ", ".join(outside[:10])
            )
        )
    return findings
