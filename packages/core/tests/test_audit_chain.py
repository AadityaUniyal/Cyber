import pytest
from sqlalchemy import create_engine, delete, insert, select, update
from sqlalchemy.orm import Session

from packsentinel_core.db import AuditLog, Base, verify_chain
from packsentinel_core.db.audit_chain import GENESIS


@pytest.fixture
def session() -> Session:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    return Session(engine)


def write(session: Session, *actions: str) -> None:
    for action in actions:
        session.add(AuditLog(actor="admin-cli", action=action, target="t", details={"n": 1}))
    session.commit()


def entries(session: Session) -> list[AuditLog]:
    session.expire_all()
    return list(session.scalars(select(AuditLog)))


def test_entries_are_chained_across_transactions(session: Session) -> None:
    write(session, "a", "b")
    write(session, "c")
    rows = sorted(entries(session), key=lambda e: e.seq or 0)
    assert [e.seq for e in rows] == [1, 2, 3]
    assert rows[0].prev_hash == GENESIS
    assert rows[1].prev_hash == rows[0].entry_hash
    report = verify_chain(rows)
    assert report.intact and report.entries == 3
    assert (report.head_seq, report.head_hash) == (3, rows[2].entry_hash)


def test_editing_a_past_entry_is_detected(session: Session) -> None:
    write(session, "a", "b", "c")
    session.execute(update(AuditLog).where(AuditLog.seq == 2).values(target="someone-else"))
    session.commit()
    assert verify_chain(entries(session)).broken_at == 2


def test_deleting_a_past_entry_is_detected(session: Session) -> None:
    write(session, "a", "b", "c")
    session.execute(delete(AuditLog).where(AuditLog.seq == 2))
    session.commit()
    assert verify_chain(entries(session)).broken_at == 3


def test_entries_from_before_the_chain_are_counted_not_verified(session: Session) -> None:
    session.execute(insert(AuditLog).values(actor="old", action="legacy", details={}))
    write(session, "a")
    report = verify_chain(entries(session))
    assert report.intact
    assert (report.entries, report.legacy) == (1, 1)
