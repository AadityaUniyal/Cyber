import json

import pytest

from packsentinel_core.lockfile import LockfileError, parse_lockfile

REG = "https://registry.npmjs.org"


def v3(packages: dict[str, dict[str, object]]) -> str:
    return json.dumps(
        {"name": "app", "lockfileVersion": 3, "packages": {"": {"name": "app"}, **packages}}
    )


def test_v3_lists_registry_packages_with_integrity_and_dev_flag() -> None:
    express: dict[str, object] = {
        "version": "4.21.2",
        "resolved": f"{REG}/express/-/express-4.21.2.tgz",
        "integrity": "sha512-abc",
    }
    types: dict[str, object] = {
        "version": "22.10.0",
        "resolved": f"{REG}/@types/node/-/node-22.10.0.tgz",
        "dev": True,
    }
    lock = parse_lockfile(v3({"node_modules/express": express, "node_modules/@types/node": types}))
    assert [(p.ref.name, p.ref.version, p.dev) for p in lock.packages] == [
        ("@types/node", "22.10.0", True),
        ("express", "4.21.2", False),
    ]
    assert lock.packages[1].integrity == "sha512-abc"
    assert [p.ref.name for p in lock.production().packages] == ["express"]


def test_nested_copies_are_deduplicated_and_prod_wins() -> None:
    lock = parse_lockfile(v3({
        "node_modules/a": {"version": "1.0.0", "dev": True},
        "node_modules/b/node_modules/a": {"version": "1.0.0"},
        "node_modules/c/node_modules/a": {"version": "2.0.0"},
    }))  # fmt: skip
    assert [(p.ref.version, p.dev) for p in lock.packages] == [("1.0.0", False), ("2.0.0", False)]


def test_aliases_use_the_real_package_name() -> None:
    lock = parse_lockfile(v3({"node_modules/my-lodash": {"name": "lodash", "version": "4.17.21"}}))
    assert lock.packages[0].ref.name == "lodash"


def test_links_and_bundled_entries_are_skipped() -> None:
    lock = parse_lockfile(v3({
        "node_modules/local-pkg": {"resolved": "packages/local-pkg", "link": True},
        "node_modules/x": {"version": "1.0.0", "inBundle": True},
    }))  # fmt: skip
    assert lock.packages == [] and lock.unverifiable == []


def test_git_file_and_foreign_hosts_are_reported_not_trusted() -> None:
    lock = parse_lockfile(v3({
        "node_modules/gitdep": {"version": "git+ssh://git@github.com/a/b.git#abc"},
        "node_modules/tarball": {"version": "1.0.0", "resolved": "https://evil.example/t.tgz"},
        "node_modules/filedep": {"version": "1.0.0", "resolved": "file:../vendor/filedep"},
    }))  # fmt: skip
    assert lock.packages == []
    reasons = {u.name: u.reason for u in lock.unverifiable}
    assert reasons == {
        "gitdep": "not installed from a registry",
        "tarball": "resolved from evil.example",
        "filedep": "not installed from a registry",
    }


def test_extra_registry_hosts_can_be_trusted() -> None:
    text = v3(
        {
            "node_modules/x": {
                "version": "1.0.0",
                "resolved": "http://localhost:4873/x/-/x-1.0.0.tgz",
            }
        }
    )
    assert parse_lockfile(text).packages == []
    assert len(parse_lockfile(text, ["registry.npmjs.org", "localhost"]).packages) == 1


def test_lockfile_v1_nested_dependencies() -> None:
    text = json.dumps({"lockfileVersion": 1, "dependencies": {
        "a": {"version": "1.0.0", "resolved": f"{REG}/a/-/a-1.0.0.tgz",
              "dependencies": {"b": {"version": "2.0.0", "dev": True}}},
    }})  # fmt: skip
    assert [(p.ref.name, p.dev) for p in parse_lockfile(text).packages] == [
        ("a", False),
        ("b", True),
    ]


def test_invalid_names_are_unverifiable() -> None:
    lock = parse_lockfile(v3({"node_modules/../../etc": {"version": "1.0.0"}}))
    assert lock.packages == [] and len(lock.unverifiable) == 1


@pytest.mark.parametrize("text", ["not json", "[]", '{"name": "x"}', '{"lockfileVersion": 9}'])
def test_rejects_non_lockfiles(text: str) -> None:
    with pytest.raises(LockfileError):
        parse_lockfile(text)


def test_blast_radius_follows_node_resolution() -> None:
    def pkg(version: str, deps: tuple[str, ...] = (), dev: bool = False) -> dict[str, object]:
        return {"version": version, "dependencies": dict.fromkeys(deps, "*"), "dev": dev}

    lock = parse_lockfile(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"a": "*", "e": "*"}, "devDependencies": {"d": "*"}},
                    "node_modules/a": pkg("1.0.0", ("b",)),
                    "node_modules/b": pkg("1.0.0", ("c", "a")),  # a <-> b cycle
                    "node_modules/c": pkg("1.0.0"),
                    "node_modules/d": pkg("1.0.0", ("b",), dev=True),
                    "node_modules/e": pkg("1.0.0", ("c",)),
                    "node_modules/e/node_modules/c": pkg("2.0.0"),  # e gets its own c
                },
            }
        )
    )
    radius = {(p.ref.name, p.ref.version): (p.introduced_by, p.path) for p in lock.packages}
    assert radius[("a", "1.0.0")] == (("a", "d"), ("a",))
    assert radius[("b", "1.0.0")] == (("a", "d"), ("a", "b"))
    assert radius[("c", "1.0.0")] == (("a", "d"), ("a", "b", "c"))
    assert radius[("c", "2.0.0")] == (("e",), ("e", "c"))
    assert radius[("d", "1.0.0")] == (("d",), ("d",))


def test_blast_radius_is_empty_without_a_dependency_graph() -> None:
    lock = parse_lockfile(
        json.dumps({"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0"}}})
    )
    assert lock.packages[0].introduced_by == ()
    assert lock.packages[0].path == ()
