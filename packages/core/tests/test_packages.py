import pytest

from packsentinel_core.domain import Ecosystem
from packsentinel_core.packages import InvalidPackageRef, PackageRef, SemVer


@pytest.mark.parametrize(
    ("text", "name", "version"),
    [
        ("npm:left-pad@1.3.0", "left-pad", "1.3.0"),
        ("npm:@babel/core@7.26.0", "@babel/core", "7.26.0"),
        ("NPM:JSONStream@1.3.5", "JSONStream", "1.3.5"),
        ("npm:foo@1.0.0-beta.2+build.7", "foo", "1.0.0-beta.2+build.7"),
    ],
)
def test_parses_valid_refs(text: str, name: str, version: str) -> None:
    ref = PackageRef.parse(text)
    assert (ref.ecosystem, ref.name, ref.version) == (Ecosystem.NPM, name, version)


@pytest.mark.parametrize(
    "text",
    [
        "left-pad@1.3.0",  # no ecosystem
        "pypi:requests@2.0.0",  # unsupported for now
        "npm:left-pad",  # no version
        "npm:@scope/name",  # scope only, no version
        "npm:../../etc/passwd@1.0.0",  # path traversal
        "npm:foo/bar@1.0.0",  # slash without scope
        "npm:http://evil.test/x@1.0.0",  # URL
        "npm:.hidden@1.0.0",  # leading dot
        "npm:_private@1.0.0",  # leading underscore
        "npm:foo bar@1.0.0",  # whitespace
        "npm:foo%2f..@1.0.0",  # encoded traversal
        "npm:foo@latest",  # dist-tags are not versions
        "npm:foo@1.0",  # incomplete semver
        "npm:foo@01.0.0",  # leading zero
        "npm:foo@1.0.0?x=1",  # query string
        "npm:" + "a" * 215 + "@1.0.0",  # too long
    ],
)
def test_rejects_invalid_refs(text: str) -> None:
    with pytest.raises(InvalidPackageRef):
        PackageRef.parse(text)


def test_direct_construction_is_validated_too() -> None:
    with pytest.raises(InvalidPackageRef):
        PackageRef(Ecosystem.NPM, "../x", "1.0.0")


def test_registry_path_encodes_scope_slash() -> None:
    assert PackageRef.parse("npm:@types/node@22.0.0").registry_path == "@types%2Fnode"
    assert PackageRef.parse("npm:left-pad@1.3.0").registry_path == "left-pad"


def test_str_round_trips() -> None:
    assert str(PackageRef.parse("npm:@a/b@1.2.3")) == "npm:@a/b@1.2.3"


def test_semver_ordering() -> None:
    ordered = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "1.0.1",
        "1.10.0",
        "2.0.0",
    ]
    assert sorted(ordered, key=SemVer.parse) == ordered
