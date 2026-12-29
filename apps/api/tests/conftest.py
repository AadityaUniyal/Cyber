from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import create_engine

from packsentinel_api.deps import InMemoryDispatcher
from packsentinel_api.main import create_app
from packsentinel_api.ratelimit import InMemoryLimiter
from packsentinel_core.config import Settings
from packsentinel_core.db import Base


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    path = tmp_path / "test.db"
    engine = create_engine(f"sqlite:///{path.as_posix()}")
    Base.metadata.create_all(engine)
    engine.dispose()
    return path


@pytest.fixture
def dispatcher() -> InMemoryDispatcher:
    return InMemoryDispatcher()


@pytest.fixture
def client(db_path: Path, dispatcher: InMemoryDispatcher) -> Iterator[TestClient]:
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None, database_url=SecretStr(f"sqlite+aiosqlite:///{db_path.as_posix()}")
    )
    app = create_app(settings, dispatcher=dispatcher, limiter=InMemoryLimiter())
    with TestClient(app) as test_client:
        yield test_client
