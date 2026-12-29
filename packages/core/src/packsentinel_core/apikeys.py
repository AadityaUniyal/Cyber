"""API keys (docs/09, "Authentication"): ``psk_`` followed by 40 URL-safe characters.

The full key is shown once at creation. The database keeps its SHA-256 and a short
prefix for display, so a database leak does not leak usable keys.
"""

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from enum import StrEnum

KEY_PREFIX = "psk_"
_RANDOM_BYTES = 30  # 240 bits -> 40 base64url characters
DISPLAY_PREFIX_LENGTH = 12  # "psk_" + 8 characters


class Scope(StrEnum):
    PACKAGE_READ = "package:read"
    SCAN_WRITE = "scan:write"
    SCAN_READ = "scan:read"
    ADMIN = "admin"


@dataclass(frozen=True)
class NewKey:
    key: str  # show once, never store
    prefix: str
    key_hash: str


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def generate_key() -> NewKey:
    key = KEY_PREFIX + secrets.token_urlsafe(_RANDOM_BYTES)
    return NewKey(key=key, prefix=key[:DISPLAY_PREFIX_LENGTH], key_hash=hash_key(key))


MIN_SEED_LENGTH = 32


def derive_key(seed: str) -> str:
    """The API key for a shared secret seed: ``psk_`` + 40 base64url characters.

    Lets two services that receive the same generated secret (a hosting platform's
    environment group) agree on a key without anyone copying it. The dashboard computes
    the same value (apps/web/src/lib/api.ts); a test pins both to one vector.
    """
    if len(seed) < MIN_SEED_LENGTH:
        raise ValueError(f"key seed must be at least {MIN_SEED_LENGTH} characters")
    digest = hashlib.sha256(b"packsentinel-api-key:" + seed.encode()).digest()
    return KEY_PREFIX + base64.urlsafe_b64encode(digest).decode().rstrip("=")[:40]


def looks_like_key(value: str) -> bool:
    body = value[len(KEY_PREFIX) :]
    return value.startswith(KEY_PREFIX) and 20 <= len(body) <= 100 and body.isascii()


def same_hash(a: str, b: str) -> bool:
    return hmac.compare_digest(a, b)


def parse_scopes(values: list[str]) -> list[Scope]:
    """Validate scope names; raises ValueError on an unknown one."""
    return sorted({Scope(v) for v in values})
