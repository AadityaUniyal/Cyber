import pytest

from packsentinel_core.lockfile import (
    LockedPackage,
    LockfileError,
    parse_any_lockfile,
    parse_lockfile,
    parse_pnpm_lockfile,
)

LOCK = """
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      app-lib:
        specifier: ^1.0.0
        version: 1.0.0(react@19.0.0)
      react:
        specifier: 19.0.0
        version: 19.0.0
      sw:
        specifier: npm:string-width@^4
        version: string-width@4.2.3
      local:
        specifier: link:../local
        version: link:../local
    devDependencies:
      tester:
        specifier: ^2
        version: 2.0.0
  packages/other:
    dependencies:
      '@s/util':
        specifier: ^3
        version: 3.0.0
packages:
  app-lib@1.0.0:
    resolution: {integrity: sha512-applib}
  react@19.0.0:
    resolution: {integrity: sha512-react}
  string-width@4.2.3:
    resolution: {integrity: sha512-sw}
  tester@2.0.0:
    resolution: {integrity: sha512-tester}
  '@s/util@3.0.0':
    resolution: {integrity: sha512-util}
  deep@1.0.0:
    resolution: {integrity: sha512-deep}
  evil@0.1.0:
    resolution: {tarball: https://evil.example/evil-0.1.0.tgz}
  gitdep@1.0.0:
    resolution: {type: git, repo: https://github.com/x/gitdep, commit: abc}
snapshots:
  app-lib@1.0.0(react@19.0.0):
    dependencies:
      deep: 1.0.0
      react: 19.0.0
  react@19.0.0: {}
  string-width@4.2.3: {}
  tester@2.0.0:
    dependencies:
      deep: 1.0.0
      evil: 0.1.0
      gitdep: 1.0.0
  '@s/util@3.0.0': {}
  deep@1.0.0: {}
  evil@0.1.0: {}
  gitdep@1.0.0: {}
"""


def by_name() -> dict[str, LockedPackage]:
    return {p.ref.name: p for p in parse_pnpm_lockfile(LOCK).packages}


def test_versions_integrity_and_peer_suffixes() -> None:
    pkgs = by_name()
    app = pkgs["app-lib"]
    assert str(app.ref) == "npm:app-lib@1.0.0"
    assert app.integrity == "sha512-applib"
    assert str(pkgs["@s/util"].ref) == "npm:@s/util@3.0.0"


def test_aliases_resolve_to_the_real_package() -> None:
    sw = by_name()["string-width"]
    assert sw.introduced_by == ("sw",) and sw.path == ("sw",)


def test_dev_only_unless_a_production_import_reaches_it() -> None:
    pkgs = by_name()
    assert pkgs["tester"].dev is True
    deep = pkgs["deep"]
    assert deep.dev is False  # reached through app-lib too
    assert deep.introduced_by == ("app-lib", "tester")
    assert deep.path == ("app-lib", "deep")
    assert pkgs["@s/util"].dev is False  # another workspace importer


def test_other_hosts_git_and_links_are_not_trusted() -> None:
    lock = parse_pnpm_lockfile(LOCK)
    names = {p.ref.name for p in lock.packages}
    assert {"evil", "gitdep", "local"}.isdisjoint(names)
    reasons = {u.name: u.reason for u in lock.unverifiable}
    assert reasons == {
        "evil": "resolved from evil.example",
        "gitdep": "not installed from a registry",
    }


def test_an_allow_listed_registry_tarball_is_accepted() -> None:
    lock = parse_pnpm_lockfile(LOCK, ["registry.npmjs.org", "evil.example"])
    assert "evil" in {p.ref.name for p in lock.packages}


def test_bad_input_is_rejected() -> None:
    with pytest.raises(LockfileError, match="unsupported pnpm lockfileVersion"):
        parse_pnpm_lockfile("lockfileVersion: '6.0'\n")
    with pytest.raises(LockfileError, match="no lockfileVersion"):
        parse_pnpm_lockfile("just: text\n")
    with pytest.raises(LockfileError, match="not valid YAML"):
        parse_pnpm_lockfile("a: [unclosed\n")
    with pytest.raises(LockfileError, match="unexpected pnpm package key"):
        parse_pnpm_lockfile("lockfileVersion: '9.0'\nsnapshots:\n  nonsense: {}\n")


def test_yaml_tags_cannot_build_python_objects() -> None:
    with pytest.raises(LockfileError):
        parse_pnpm_lockfile("lockfileVersion: !!python/object/apply:os.system ['echo x']\n")


def test_parser_is_chosen_by_file_name() -> None:
    assert len(parse_any_lockfile("pnpm-lock.yaml", LOCK).packages) == 6
    npm = '{"lockfileVersion": 3, "packages": {"": {}}}'
    assert parse_any_lockfile("package-lock.json", npm).packages == parse_lockfile(npm).packages
