import pytest

from packsentinel_core.apikeys import (
    KEY_PREFIX,
    Scope,
    generate_key,
    hash_key,
    looks_like_key,
    parse_scopes,
)


def test_generated_key_shape_and_hash() -> None:
    new = generate_key()
    assert new.key.startswith(KEY_PREFIX)
    assert len(new.key) == len(KEY_PREFIX) + 40
    assert new.prefix == new.key[:12]
    assert new.key_hash == hash_key(new.key) and len(new.key_hash) == 64
    assert new.key not in new.key_hash
    assert generate_key().key != new.key


def test_looks_like_key() -> None:
    assert looks_like_key(generate_key().key)
    assert not looks_like_key("Bearer xyz")
    assert not looks_like_key(KEY_PREFIX + "short")


def test_parse_scopes() -> None:
    assert parse_scopes(["scan:read", "package:read", "scan:read"]) == [
        Scope.PACKAGE_READ,
        Scope.SCAN_READ,
    ]
    with pytest.raises(ValueError, match="not a valid Scope"):
        parse_scopes(["root"])
