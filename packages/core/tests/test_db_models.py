import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from packsentinel_core.db import Base, IngestStatus, Package, PackageVersion, Scan, ScanItem
from packsentinel_core.domain import Ecosystem


@pytest.fixture
def session() -> Session:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    return Session(engine)


def test_version_defaults(session: Session) -> None:
    pkg = Package(ecosystem=Ecosystem.NPM, name="left-pad")
    session.add(PackageVersion(package=pkg, version="1.3.0"))
    session.commit()
    stored = session.scalars(select(PackageVersion)).one()
    assert stored.ingest_status is IngestStatus.PENDING
    assert stored.maintainers == []
    assert stored.package.name == "left-pad"


def test_package_name_unique_per_ecosystem(session: Session) -> None:
    session.add_all(
        [Package(ecosystem=Ecosystem.NPM, name="x"), Package(ecosystem=Ecosystem.NPM, name="x")]
    )
    with pytest.raises(IntegrityError):
        session.commit()


def test_version_unique_per_package(session: Session) -> None:
    pkg = Package(ecosystem=Ecosystem.NPM, name="x")
    session.add_all(
        [PackageVersion(package=pkg, version="1.0.0"), PackageVersion(package=pkg, version="1.0.0")]
    )
    with pytest.raises(IntegrityError):
        session.commit()


def test_scan_items_cascade_with_the_scan(session: Session) -> None:
    pv = PackageVersion(package=Package(ecosystem=Ecosystem.NPM, name="x"), version="1.0.0")
    scan = Scan(source="cli", policy={"warn_threshold": 40})
    scan.items.append(ScanItem(package_version=pv, integrity="sha512-abc"))
    session.add(scan)
    session.commit()
    stored = session.scalars(select(Scan)).one()
    assert stored.unverifiable == []
    assert stored.items[0].dev is False
    session.delete(stored)
    session.commit()
    assert session.scalars(select(ScanItem)).all() == []


def test_a_version_appears_once_per_scan(session: Session) -> None:
    pv = PackageVersion(package=Package(ecosystem=Ecosystem.NPM, name="x"), version="1.0.0")
    scan = Scan(source="cli", policy={})
    scan.items.extend([ScanItem(package_version=pv), ScanItem(package_version=pv)])
    session.add(scan)
    with pytest.raises(IntegrityError):
        session.commit()
