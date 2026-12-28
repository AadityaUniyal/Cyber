"""FastAPI application factory.

Run locally with:  uv run uvicorn packsentinel_api.main:app --reload
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from packsentinel_api.health import router as health_router
from packsentinel_core import __version__
from packsentinel_core.config import Settings, get_settings


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    app = FastAPI(
        title="PackSentinel API",
        version=__version__,
        # Interactive docs are handy in development but expand attack surface in production.
        docs_url="/docs" if settings.environment != "production" else None,
        redoc_url=None,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "Idempotency-Key"],
    )
    app.include_router(health_router)
    return app


app = create_app()
