import asyncio

from packsentinel_api.ratelimit import InMemoryLimiter, RedisLimiter


def test_in_memory_limiter_counts_per_bucket() -> None:
    limiter = InMemoryLimiter()

    async def go() -> list[bool]:
        return [(await limiter.hit(b, 2)).allowed for b in ("a", "a", "a", "b")]

    assert asyncio.run(go()) == [True, True, False, True]


def test_redis_outage_fails_open() -> None:
    limiter = RedisLimiter("redis://127.0.0.1:1/0")  # nothing listens on port 1

    async def go() -> bool:
        try:
            return (await limiter.hit("a", 1)).allowed
        finally:
            await limiter.close()

    assert asyncio.run(go())
