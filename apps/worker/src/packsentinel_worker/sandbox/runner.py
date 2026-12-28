"""Run one package in the dynamic sandbox (docs/adr/0004, threat model T1/T2).

Each run gets its own internal Docker network (no route out), a sinkhole as the only
peer, and a sandbox container that is:

* run under gVisor (``runsc``). Plain ``runc`` is refused, except for the benign demo
  fixtures when ``sandbox_allow_weak_runtime`` is set (never in production);
* non-root, all capabilities dropped, ``no-new-privileges``, read-only root filesystem
  with small tmpfs work dirs, CPU, memory and PID limits, and a hard timeout;
* given no mounts and no secrets: the tarball arrives on stdin, and the only credentials
  inside are fresh honeytokens.

Everything is torn down afterwards, whatever happened.
"""

import base64
import json
import subprocess
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Protocol

from packsentinel_core.config import Settings
from packsentinel_core.packages import PackageRef
from packsentinel_rules.dynamic import make_honeytokens

RESULT_MARKER = "PACKSENTINEL-RESULT "
LABEL = "packsentinel.sandbox=1"
_SINKHOLE_READY_ATTEMPTS = 20


class SandboxUnavailable(Exception):
    """The sandbox cannot run this package safely here. ``reason`` is a stable code."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


@dataclass
class SandboxResult:
    status: str  # done, timeout, error, unpack_failed, bad_manifest
    runtime: str
    weak_runtime: bool
    honeytokens: dict[str, str]
    trace: str = ""
    events: str = ""
    install_exit: int | None = None
    import_exit: int | None = None
    trace_truncated: bool = False
    log: str = ""
    detail: str = ""


@dataclass(frozen=True)
class Completed:
    returncode: int
    stdout: str
    stderr: str


class Docker(Protocol):
    def __call__(
        self, args: Sequence[str], *, input: bytes | None = None, timeout: float = 30
    ) -> Completed: ...


def docker_cli(
    args: Sequence[str], *, input: bytes | None = None, timeout: float = 30
) -> Completed:
    proc = subprocess.run(  # noqa: S603 - fixed executable, arguments built here
        ["docker", *args],  # noqa: S607 - resolved from PATH inside the worker image
        input=input,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    return Completed(
        proc.returncode,
        proc.stdout.decode("utf-8", "replace"),
        proc.stderr.decode("utf-8", "replace"),
    )


def available_runtimes(docker: Docker) -> set[str]:
    out = docker(["info", "--format", "{{json .Runtimes}}"])
    if out.returncode != 0:
        raise SandboxUnavailable("docker_unavailable", out.stderr.strip()[:200])
    try:
        runtimes = json.loads(out.stdout or "{}")
    except ValueError as exc:
        raise SandboxUnavailable("docker_unavailable", "unreadable runtime list") from exc
    return set(runtimes) if isinstance(runtimes, dict) else set()


def choose_runtime(available: set[str], settings: Settings, ref: PackageRef) -> tuple[str, bool]:
    """Return (runtime, weak). Never runs untrusted code under runc."""
    if settings.sandbox_runtime in available:
        return settings.sandbox_runtime, settings.sandbox_runtime != "runsc"
    benign = settings.dev_registry_scope and ref.name.startswith(f"{settings.dev_registry_scope}/")
    if settings.sandbox_allow_weak_runtime and benign:
        return "runc", True
    raise SandboxUnavailable(
        "runtime_unavailable",
        f"{settings.sandbox_runtime} is not installed; refusing to run {ref} under runc",
    )


def _hardening(runtime: str) -> list[str]:
    return [
        "--runtime", runtime,
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--read-only",
        "--label", LABEL,
    ]  # fmt: skip


def sinkhole_command(name: str, network: str, runtime: str, image: str) -> list[str]:
    return [
        "run", "-d", "--name", name, "--network", network,
        *_hardening(runtime),
        "--pids-limit", "64", "--memory", "128m", "--cpus", "0.5",
        image,
    ]  # fmt: skip


def sandbox_command(
    name: str, network: str, dns: str, runtime: str, image: str, tokens: dict[str, str]
) -> list[str]:
    tmpfs = [
        "/sandbox/app:rw,exec,nosuid,mode=1777,size=256m",
        "/sandbox/out:rw,noexec,nosuid,mode=1777,size=64m",
        "/home/node:rw,exec,nosuid,mode=1777,size=64m",
        "/tmp:rw,exec,nosuid,mode=1777,size=64m",  # noqa: S108 - inside the container
    ]
    env = [arg for key, value in sorted(tokens.items()) for arg in ("-e", f"{key}={value}")]
    return [
        "run", "-i", "--rm", "--name", name, "--network", network, "--dns", dns,
        *_hardening(runtime),
        *[arg for mount in tmpfs for arg in ("--tmpfs", mount)],
        "--pids-limit", "256", "--memory", "1g", "--memory-swap", "1g", "--cpus", "1",
        "--user", "node",
        *env,
        image,
    ]  # fmt: skip


def parse_result(stdout: str) -> dict[str, object] | None:
    for line in reversed(stdout.splitlines()):
        if line.startswith(RESULT_MARKER):
            try:
                data = json.loads(line[len(RESULT_MARKER) :])
            except ValueError:
                return None
            return data if isinstance(data, dict) else None
    return None


def _sinkhole_ip(docker: Docker, name: str) -> str:
    logs = Completed(1, "", "")
    for _ in range(_SINKHOLE_READY_ATTEMPTS):
        logs = docker(["logs", name])
        for line in logs.stdout.splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if isinstance(event, dict) and event.get("kind") == "ready":
                return str(event["ip"])
        time.sleep(0.5)
    raise SandboxUnavailable("sinkhole_not_ready", logs.stderr.strip()[:200])


@dataclass
class SandboxRunner:
    settings: Settings
    docker: Docker = docker_cli
    _available: set[str] | None = field(default=None, repr=False)

    def run(self, ref: PackageRef, tarball: bytes) -> SandboxResult:
        if self._available is None:
            self._available = available_runtimes(self.docker)
        runtime, weak = choose_runtime(self._available, self.settings, ref)
        tokens = make_honeytokens()
        run_id = uuid.uuid4().hex[:12]
        network, sink, box = f"ps-sbx-net-{run_id}", f"ps-sbx-sink-{run_id}", f"ps-sbx-{run_id}"
        result = SandboxResult("error", runtime, weak, tokens)

        made = self.docker(["network", "create", "--internal", "--label", LABEL, network])
        if made.returncode != 0:
            raise SandboxUnavailable("network_failed", made.stderr.strip()[:200])
        try:
            started = self.docker(
                sinkhole_command(sink, network, runtime, self.settings.sinkhole_image)
            )
            if started.returncode != 0:
                raise SandboxUnavailable("sinkhole_failed", started.stderr.strip()[:200])
            dns = _sinkhole_ip(self.docker, sink)
            command = sandbox_command(
                box, network, dns, runtime, self.settings.sandbox_image, tokens
            )
            try:
                done = self.docker(
                    command, input=tarball, timeout=self.settings.sandbox_timeout_seconds
                )
            except subprocess.TimeoutExpired:
                result.status, result.detail = "timeout", "sandbox hit its time limit"
            else:
                data = parse_result(done.stdout)
                if data is None:
                    result.detail = (done.stderr or done.stdout).strip()[-500:]
                else:
                    result.status = str(data.get("status", "error"))
                    result.trace = base64.b64decode(str(data.get("trace", ""))).decode(
                        "utf-8", "replace"
                    )
                    result.install_exit = _int(data.get("install_exit"))
                    result.import_exit = _int(data.get("import_exit"))
                    result.trace_truncated = bool(data.get("trace_truncated"))
                    result.log = str(data.get("log", ""))[-4000:]
            result.events = self.docker(["logs", sink]).stdout
        finally:
            self.docker(["rm", "-f", box, sink])
            self.docker(["network", "rm", network])
        return result


def _int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None
