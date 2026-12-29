import pytest

from packsentinel_core.apikeys import (
    KEY_PREFIX,
    Scope,
    derive_key,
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


# Shared with apps/web/tests/api-key.test.ts: both implementations must derive this key.
SEED = "render-generated-seed-0123456789abcdef"
SEED_KEY_SHA256 = "69d46d4c23e535d47c839e02ed26580f08bd55a02c3c8454996401d7e5b5a7a6"


def test_derived_key_matches_the_shared_vector() -> None:
    key = derive_key(SEED)
    assert looks_like_key(key)
    assert len(key) == 44
    assert hash_key(key) == SEED_KEY_SHA256
    assert derive_key(SEED) == key  # deterministic
    assert derive_key(SEED + "x") != key


def test_short_seeds_are_refused() -> None:
    with pytest.raises(ValueError, match="at least 32"):
        derive_key("too-short")
