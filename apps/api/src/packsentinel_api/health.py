"""Liveness and readiness probes (docs/09-api-design.md#health)."""

from typing import Literal

from fastapi import APIRouter
from pydantic import BaseModel

from packsentinel_core import __version__

router = APIRouter(tags=["health"])


class Liveness(BaseModel):
    status: Literal["ok"] = "ok"
    version: str = __version__


@router.get("/healthz", response_model=Liveness)
async def healthz() -> Liveness:
    """The process is up. Deliberately checks nothing else."""
    return Liveness()
