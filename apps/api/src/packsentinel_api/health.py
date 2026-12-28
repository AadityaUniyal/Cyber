"""Liveness and readiness probes (docs/09-api-design.md#health)."""

import asyncio
from collections.abc import Awaitable, Callable
from typing import Annotated, Literal

import redis.asyncio as aioredis
from fastapi import APIRouter, Depends, Response, status
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from packsentinel_core import __version__
from packsentinel_core.config import Settings, get_settings

router = APIRouter(tags=["health"])

CHECK_TIMEOUT_SECONDS = 2.0

Check = Callable[[], Awaitable[None]]


class Liveness(BaseModel):
    status: Literal["ok"] = "ok"
    version: str = __version__


class Readiness(BaseModel):
    status: Literal["ready", "not_ready"]
    checks: dict[str, Literal["ok", "fail"]]


@router.get("/healthz", response_model=Liveness)
async def healthz() -> Liveness:
    """The process is up. Deliberately checks nothing else."""
    return Liveness()


def get_readiness_checks(
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, Check]:
    """Dependencies the API cannot serve traffic without. Overridden in tests."""

    async def check_postgres() -> None:
        engine = create_async_engine(settings.database_url.get_secret_value())
        try:
            async with engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
        finally:
            await engine.dispose()

    async def check_redis() -> None:
        client = aioredis.from_url(settings.redis_url)
        try:
            await client.ping()
        finally:
            await client.aclose()

    return {"postgres": check_postgres, "redis": check_redis}


async def _run(check: Check) -> Literal["ok", "fail"]:
    try:
        await asyncio.wait_for(check(), timeout=CHECK_TIMEOUT_SECONDS)
    except Exception:
        # Never leak connection strings or stack traces through a public endpoint.
        return "fail"
    return "ok"


@router.get("/readyz", response_model=Readiness)
async def readyz(
    response: Response,
    checks: Annotated[dict[str, Check], Depends(get_readiness_checks)],
) -> Readiness:
    names = list(checks)
    results = await asyncio.gather(*(_run(checks[name]) for name in names))
    outcome = dict(zip(names, results, strict=True))
    ready = all(result == "ok" for result in results)
    if not ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return Readiness(status="ready" if ready else "not_ready", checks=outcome)
