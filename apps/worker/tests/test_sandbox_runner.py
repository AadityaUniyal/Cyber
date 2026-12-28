import base64
import json
import subprocess
from collections.abc import Sequence

import pytest

from packsentinel_core.config import Settings
from packsentinel_core.packages import PackageRef
from packsentinel_worker.sandbox.runner import (
    Completed,
    SandboxRunner,
    SandboxUnavailable,
    choose_runtime,
    parse_result,
    sandbox_command,
)

DEMO = PackageRef.parse("npm:@packsentinel-demo/text-utils@1.0.1")
REAL = PackageRef.parse("npm:left-pad@1.3.0")
RUNTIMES_RUNC = json.dumps({"runc": {}, "io.containerd.runc.v2": {}})
RUNTIMES_GVISOR = json.dumps({"runc": {}, "runsc": {}})


def settings(**kw: object) -> Settings:
    return Settings(_env_file=None, sandbox_enabled=True, **kw)  # type: ignore[call-arg, arg-type]


class FakeDocker:
    def __init__(self, runtimes: str = RUNTIMES_GVISOR, result: dict[str, object] | None = None,
                 timeout: bool = False) -> None:  # fmt: skip
        self.calls: list[list[str]] = []
        self.inputs: list[bytes | None] = []
        self.runtimes = runtimes
        self.result = result
        self.timeout = timeout

    def __call__(
        self, args: Sequence[str], *, input: bytes | None = None, timeout: float = 30
    ) -> Completed:
        args = list(args)
        self.calls.append(args)
        self.inputs.append(input)
        if args[:1] == ["info"]:
            return Completed(0, self.runtimes, "")
        if args[:2] == ["logs", args[1]] and "sink" in args[1]:
            lines = [json.dumps({"kind": "ready", "ip": "10.9.0.2"}),
                     json.dumps({"kind": "dns", "name": "collector.invalid"})]  # fmt: skip
            return Completed(0, "\n".join(lines), "")
        if args[:2] == ["run", "-i"]:
            if self.timeout:
                raise subprocess.TimeoutExpired("docker", timeout)
            line = "PACKSENTINEL-RESULT " + json.dumps(self.result) if self.result else "boom"
            return Completed(0, "npm noise\n" + line + "\n", "")
        return Completed(0, "", "")


def test_gvisor_is_used_when_installed() -> None:
    assert choose_runtime({"runc", "runsc"}, settings(), REAL) == ("runsc", False)


def test_runc_is_refused_for_real_packages_even_with_the_weak_flag() -> None:
    with pytest.raises(SandboxUnavailable, match="refusing to run npm:left-pad"):
        choose_runtime({"runc"}, settings(sandbox_allow_weak_runtime=True), REAL)


def test_runc_is_refused_for_the_demo_scope_without_the_flag() -> None:
    with pytest.raises(SandboxUnavailable) as err:
        choose_runtime({"runc"}, settings(), DEMO)
    assert err.value.reason == "runtime_unavailable"


def test_weak_runtime_only_for_demo_fixtures() -> None:
    assert choose_runtime({"runc"}, settings(sandbox_allow_weak_runtime=True), DEMO) == (
        "runc",
        True,
    )


def test_sandbox_command_is_locked_down() -> None:
    cmd = sandbox_command("box", "net", "10.9.0.2", "runsc", "img", {"NPM_TOKEN": "npm_x"})
    joined = " ".join(cmd)
    for flag in ["--runtime runsc", "--cap-drop ALL", "--security-opt no-new-privileges",
                 "--read-only", "--network net", "--dns 10.9.0.2", "--pids-limit 256",
                 "--memory 1g", "--user node", "-e NPM_TOKEN=npm_x"]:  # fmt: skip
        assert flag in joined
    assert "-v" not in cmd and "--volume" not in cmd and "--privileged" not in cmd
    assert cmd[-1] == "img"


def test_a_run_tears_everything_down_and_returns_the_trace() -> None:
    trace = '5 execve("/usr/bin/curl", ["curl"], 0x1) = 0\n'
    docker = FakeDocker(result={"status": "done", "install_exit": 0, "import_exit": 1,
                                "trace": base64.b64encode(trace.encode()).decode(),
                                "trace_truncated": False, "log": "ok"})  # fmt: skip
    result = SandboxRunner(settings(), docker).run(REAL, b"tarball-bytes")
    assert (result.status, result.runtime, result.weak_runtime) == ("done", "runsc", False)
    assert result.trace == trace
    assert (result.install_exit, result.import_exit) == (0, 1)
    assert "collector.invalid" in result.events
    assert set(result.honeytokens) >= {"AWS_ACCESS_KEY_ID", "GITHUB_TOKEN"}
    verbs = [c[:2] for c in docker.calls]
    assert verbs[1][:2] == ["network", "create"] and "--internal" in docker.calls[1]
    assert docker.calls[-2][:2] == ["rm", "-f"]
    assert docker.calls[-1][:2] == ["network", "rm"]
    assert b"tarball-bytes" in docker.inputs  # delivered on stdin, never mounted


def test_timeout_is_reported_and_cleaned_up() -> None:
    docker = FakeDocker(timeout=True)
    result = SandboxRunner(settings(), docker).run(REAL, b"x")
    assert result.status == "timeout"
    assert docker.calls[-1][:2] == ["network", "rm"]


def test_missing_result_line_is_an_error() -> None:
    result = SandboxRunner(settings(), FakeDocker(result=None)).run(REAL, b"x")
    assert result.status == "error"


def test_without_gvisor_nothing_is_started() -> None:
    docker = FakeDocker(runtimes=RUNTIMES_RUNC)
    with pytest.raises(SandboxUnavailable):
        SandboxRunner(settings(), docker).run(REAL, b"x")
    assert [c[0] for c in docker.calls] == ["info"]


def test_parse_result_takes_the_last_marker_line() -> None:
    out = 'PACKSENTINEL-RESULT {"status": "old"}\nnoise\nPACKSENTINEL-RESULT {"status": "done"}'
    assert parse_result(out) == {"status": "done"}
    assert parse_result("PACKSENTINEL-RESULT not-json") is None
    assert parse_result("nothing") is None
