from typing import Any, cast

import httpx

from packsentinel_core.packages import PackageRef
from packsentinel_worker.npm_registry import NpmRegistry
from packsentinel_worker.tasks import WorkerDeps


def test_only_the_demo_scope_uses_the_dev_registry() -> None:
    client = httpx.Client()
    npm = NpmRegistry(client=client)
    dev = NpmRegistry(client=client, base_url="http://verdaccio:4873", insecure_dev=True)
    unused = cast(Any, None)
    deps = WorkerDeps(
        sessions=unused,
        registry=npm,
        store=unused,
        ruleset=unused,
        dev_registry=dev,
        dev_scope="@packsentinel-demo",
    )
    assert deps.registry_for(PackageRef.parse("npm:@packsentinel-demo/a@1.0.0")) is dev
    assert deps.registry_for(PackageRef.parse("npm:@packsentinel-demox/a@1.0.0")) is npm
    assert deps.registry_for(PackageRef.parse("npm:left-pad@1.3.0")) is npm
    without = WorkerDeps(sessions=unused, registry=npm, store=unused, ruleset=unused)
    assert without.registry_for(PackageRef.parse("npm:@packsentinel-demo/a@1.0.0")) is npm
