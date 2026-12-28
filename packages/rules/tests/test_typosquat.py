import pytest

from packsentinel_rules.typosquat import find_lookalike, osa_distance, popular_names


@pytest.mark.parametrize(
    ("a", "b", "distance"),
    [("lodash", "lodash", 0), ("lodash", "lodahs", 1), ("lodash", "lodas", 1),
     ("lodash", "llodash", 1), ("lodash", "loadsh", 1), ("express", "exprss", 1),
     ("lodash", "underscore", 3)],
)  # fmt: skip
def test_osa_distance(a: str, b: str, distance: int) -> None:
    assert osa_distance(a, b) == min(distance, 3)


@pytest.mark.parametrize(
    ("name", "target"),
    [
        ("crossenv", "cross-env"),  # separator dropped (a real 2017 typosquat)
        ("cross_env", "cross-env"),
        ("lodahs", "lodash"),  # adjacent swap
        ("expresss", "express"),  # doubled letter
        ("axios-js", "axios"),  # js suffix
        ("node-chalk", "chalk"),  # node- prefix
        ("mongose", "mongoose"),  # dropped letter
        ("@babel/c0re", "@babel/core"),  # scoped names are compared with scoped ones
    ],
)
def test_flags_lookalikes(name: str, target: str) -> None:
    match = find_lookalike(name)
    assert match is not None and match.target == target


@pytest.mark.parametrize(
    "name",
    ["lodash", "react-dom", "@types/react", "@acme/react", "left-pad", "ws2", "my-fancy-tool",
     "lodash.merge", "chalk-animation", "zx"],
)  # fmt: skip
def test_leaves_popular_and_unrelated_names_alone(name: str) -> None:
    assert find_lookalike(name) is None


def test_popular_list_loads_and_skips_comments() -> None:
    names = popular_names()
    assert "lodash" in names and "@babel/core" in names
    assert not any(n.startswith("#") for n in names)
