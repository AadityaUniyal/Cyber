from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from packsentinel_api.deps import InMemoryDispatcher
from packsentinel_api.main import create_app
from packsentinel_api.ratelimit import InMemoryLimiter
from packsentinel_core.config import Settings
from packsentinel_core.db import Advisory, Base, Package, PackageVersion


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


FlagAdvisory = Callable[[str, str, str], None]


@pytest.fixture
def flag_advisory(db_path: Path) -> FlagAdvisory:
    """Attach a malicious-package advisory to a version that already exists."""

    def flag(name: str, version: str, advisory: str) -> None:
        engine = create_engine(f"sqlite:///{db_path.as_posix()}")
        with Session(engine) as session:
            query = (
                select(PackageVersion)
                .join(Package)
                .where(Package.name == name, PackageVersion.version == version)
            )
            session.add(
                Advisory(
                    package_version_id=session.scalars(query).one().id,
                    advisory_id=advisory,
                    summary=f"Malicious code in {name} (npm)",
                )
            )
            session.commit()
        engine.dispose()

    return flag
