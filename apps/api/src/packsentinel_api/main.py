"""FastAPI application factory.

Run locally with:  uv run uvicorn packsentinel_api.main:app --reload
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from packsentinel_api.alerts import router as alerts_router
from packsentinel_api.attest import router as attest_router
from packsentinel_api.catalog import router as catalog_router
from packsentinel_api.deps import CeleryDispatcher, Dispatcher
from packsentinel_api.health import router as health_router
from packsentinel_api.packages import router as packages_router
from packsentinel_api.ratelimit import Limiter, RedisLimiter
from packsentinel_api.sbom import router as sbom_router
from packsentinel_api.scans import router as scans_router
from packsentinel_core import __version__
from packsentinel_core.config import Environment, Settings, get_settings
from packsentinel_core.db.session import make_async_engine, make_async_session_factory


def create_app(
    settings: Settings | None = None,
    dispatcher: Dispatcher | None = None,
    limiter: Limiter | None = None,
) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = make_async_engine(settings)
        app.state.settings = settings
        app.state.engine = engine
        app.state.sessions = make_async_session_factory(engine)
        app.state.dispatcher = dispatcher or CeleryDispatcher(settings.redis_url)
        own_limiter = None if limiter else RedisLimiter(settings.redis_url)
        app.state.limiter = limiter or own_limiter
        yield
        if own_limiter is not None:
            await own_limiter.close()
        await engine.dispose()

    app = FastAPI(
        title="PackSentinel API",
        version=__version__,
        lifespan=lifespan,
        # Interactive docs are handy in development but expand attack surface in production.
        docs_url=None if settings.environment is Environment.PRODUCTION else "/docs",
        redoc_url=None,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "Idempotency-Key"],
        expose_headers=["RateLimit-Limit", "RateLimit-Remaining", "RateLimit-Reset"],
    )
    app.include_router(health_router)
    app.include_router(packages_router)
    app.include_router(catalog_router)
    app.include_router(scans_router)
    app.include_router(sbom_router)
    app.include_router(attest_router)
    app.include_router(alerts_router)
    return app


app = create_app()
