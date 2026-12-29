"""Per-key request limits (docs/09, "Conventions"): a fixed one-minute window per API key,
or per client address for anonymous requests in development. Counters live in Redis so
every API replica shares them. If Redis is unreachable the request is allowed and a
warning logged: the limit protects capacity, and an outage of the limiter should not take
the gate down with it."""

import logging
import time
from dataclasses import dataclass
from typing import Protocol

import redis.asyncio as aioredis
from redis.exceptions import RedisError

log = logging.getLogger(__name__)
WINDOW_SECONDS = 60


@dataclass(frozen=True)
class Decision:
    allowed: bool
    limit: int
    remaining: int
    reset_seconds: int


class Limiter(Protocol):
    async def hit(self, bucket: str, limit: int) -> Decision: ...


def _window(now: float) -> tuple[int, int]:
    start = int(now // WINDOW_SECONDS) * WINDOW_SECONDS
    return start, start + WINDOW_SECONDS - int(now)


def _decide(count: int, limit: int, reset: int) -> Decision:
    return Decision(count <= limit, limit, max(0, limit - count), max(1, reset))


class InMemoryLimiter:
    """Single-process limiter for tests and local experiments."""

    def __init__(self) -> None:
        self._counts: dict[tuple[str, int], int] = {}

    async def hit(self, bucket: str, limit: int) -> Decision:
        start, reset = _window(time.time())
        key = (bucket, start)
        self._counts[key] = self._counts.get(key, 0) + 1
        return _decide(self._counts[key], limit, reset)


class RedisLimiter:
    def __init__(self, url: str) -> None:
        self._redis = aioredis.from_url(url)

    async def hit(self, bucket: str, limit: int) -> Decision:
        start, reset = _window(time.time())
        key = f"ratelimit:{bucket}:{start}"
        try:
            async with self._redis.pipeline(transaction=True) as pipe:
                pipe.incr(key)
                pipe.expire(key, WINDOW_SECONDS * 2)
                count, _ = await pipe.execute()
        except RedisError as exc:
            log.warning("rate limiter unavailable, allowing request: %s", exc)
            return Decision(True, limit, limit, reset)
        return _decide(int(count), limit, reset)

    async def close(self) -> None:
        await self._redis.aclose()
