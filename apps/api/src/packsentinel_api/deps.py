"""Request-scoped dependencies: database sessions and the job dispatcher."""

from collections.abc import AsyncIterator
from typing import Annotated, Protocol

from celery import Celery
from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.concurrency import run_in_threadpool

from packsentinel_core.packages import PackageRef

INGEST_TASK = "packsentinel.ingest"
FETCH_QUEUE = "fetch"


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    sessions: async_sessionmaker[AsyncSession] = request.app.state.sessions
    async with sessions() as session:
        yield session


class Dispatcher(Protocol):
    async def enqueue_ingest(self, ref: PackageRef) -> None: ...


class CeleryDispatcher:
    """Sends tasks by name, so the API never imports worker code (or its dependencies)."""

    def __init__(self, broker_url: str) -> None:
        self._celery = Celery("packsentinel-api", broker=broker_url)
        self._celery.conf.update(task_serializer="json", accept_content=["json"])

    async def enqueue_ingest(self, ref: PackageRef) -> None:
        # send_task does blocking network I/O; keep it off the event loop.
        await run_in_threadpool(
            self._celery.send_task, INGEST_TASK, args=[str(ref)], queue=FETCH_QUEUE
        )


class InMemoryDispatcher:
    """Records requests instead of sending them. For tests and local experiments."""

    def __init__(self) -> None:
        self.ingested: list[str] = []

    async def enqueue_ingest(self, ref: PackageRef) -> None:
        self.ingested.append(str(ref))


def get_dispatcher(request: Request) -> Dispatcher:
    dispatcher: Dispatcher = request.app.state.dispatcher
    return dispatcher


SessionDep = Annotated[AsyncSession, Depends(get_session)]
DispatcherDep = Annotated[Dispatcher, Depends(get_dispatcher)]
