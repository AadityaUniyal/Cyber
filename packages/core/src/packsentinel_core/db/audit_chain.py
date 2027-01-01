"""Hash chain over the audit log: tamper evidence for the record of who did what.

Every new entry gets the next sequence number, the previous entry's hash and its own hash:
``sha256(prev_hash + canonical JSON of its content)``. Editing, deleting or reordering a
past entry changes a hash that a later entry depends on, and ``verify_chain`` reports the
first entry where the chain breaks.

What it does not do: someone with write access to the database can rebuild the whole
chain from the point they changed. Recording the head (``seq`` and ``entry_hash``)
somewhere they cannot write closes that gap: a rebuilt chain no longer matches a head
recorded earlier. ``checkpoint_statement`` is that record, signed like a verdict
(attestation.py); ``verify_chain(..., checkpoints=...)`` checks the chain still holds
each recorded head.
"""

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import event, select, text
from sqlalchemy.orm import Session

from packsentinel_core.db.models import AuditLog

GENESIS = "0" * 64
LOCK_KEY = 0x5053_4155_4449_54  # arbitrary: serializes chain appends on PostgreSQL


def _timestamp(value: datetime) -> str:
    # SQLite returns naive datetimes; they are stored as UTC.
    aware = value if value.tzinfo else value.replace(tzinfo=UTC)
    return aware.astimezone(UTC).isoformat(timespec="microseconds")


def entry_hash(prev_hash: str, entry: AuditLog) -> str:
    content: dict[str, Any] = {
        "seq": entry.seq,
        "org_id": str(entry.org_id) if entry.org_id else None,
        "actor": entry.actor,
        "action": entry.action,
        "target": entry.target,
        "details": entry.details or {},
        "created_at": _timestamp(entry.created_at),
    }
    canonical = json.dumps(content, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256((prev_hash + canonical).encode()).hexdigest()


def _chain_new_entries(session: Session, *_: object) -> None:
    new = [o for o in session.new if isinstance(o, AuditLog)]
    if not new:
        return
    if session.get_bind().dialect.name == "postgresql":
        # Held to the end of the transaction, so concurrent writers append one at a time.
        session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": LOCK_KEY})
    head = session.execute(
        select(AuditLog.seq, AuditLog.entry_hash)
        .where(AuditLog.seq.is_not(None))
        .order_by(AuditLog.seq.desc())
        .limit(1)
    ).first()
    seq: int = head[0] if head and head[0] else 0
    prev: str = head[1] if head and head[1] else GENESIS
    now = datetime.now(UTC)
    for entry in sorted(new, key=lambda e: e.created_at or now):
        # Column defaults are applied after this hook, but both values are hashed now.
        entry.created_at = entry.created_at or now
        entry.details = entry.details or {}
        seq += 1
        entry.seq = seq
        entry.prev_hash = prev
        entry.entry_hash = prev = entry_hash(prev, entry)


event.listen(Session, "before_flush", _chain_new_entries)


CHECKPOINT_SUBJECT = "packsentinel-audit-log"
CHECKPOINT_PREDICATE = "https://github.com/AadityaUniyal/Cyber/audit-checkpoint/v1"


def checkpoint_statement(seq: int, head_hash: str, at: datetime) -> dict[str, Any]:
    """An in-toto statement naming the chain head, for signing and recording outside."""
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": CHECKPOINT_SUBJECT, "digest": {"sha256": head_hash}}],
        "predicateType": CHECKPOINT_PREDICATE,
        "predicate": {"seq": seq, "timeRecorded": at.isoformat()},
    }


def checkpoint_of(statement: dict[str, Any]) -> tuple[int, str]:
    """(seq, entry_hash) from a checkpoint statement; ValueError if it is not one."""
    try:
        if statement["predicateType"] != CHECKPOINT_PREDICATE:
            raise ValueError("not an audit checkpoint")
        (subject,) = statement["subject"]
        return int(statement["predicate"]["seq"]), str(subject["digest"]["sha256"])
    except (KeyError, TypeError) as exc:
        raise ValueError(f"malformed audit checkpoint: {exc}") from exc


@dataclass(frozen=True)
class ChainReport:
    entries: int  # chained entries checked
    legacy: int  # entries written before the chain existed (not covered)
    head_seq: int | None
    head_hash: str | None
    broken_at: int | None  # seq of the first entry that does not verify
    # Recorded heads (seq) the chain no longer holds: the log was rewritten or truncated.
    contradicted: tuple[int, ...] = ()

    @property
    def intact(self) -> bool:
        return self.broken_at is None and not self.contradicted


def verify_chain(
    entries: Iterable[AuditLog], checkpoints: Iterable[tuple[int, str]] = ()
) -> ChainReport:
    legacy = 0
    chained: list[AuditLog] = []
    for e in entries:
        if e.seq is None:
            legacy += 1
        else:
            chained.append(e)
    chained.sort(key=lambda e: e.seq or 0)
    prev, expected_seq = GENESIS, 1
    for e in chained:
        if e.seq != expected_seq or e.prev_hash != prev or e.entry_hash != entry_hash(prev, e):
            return ChainReport(len(chained), legacy, None, None, e.seq)
        prev, expected_seq = e.entry_hash, expected_seq + 1
    head = chained[-1] if chained else None
    by_seq = {e.seq: e.entry_hash for e in chained}
    contradicted = tuple(sorted(seq for seq, h in checkpoints if by_seq.get(seq) != h))
    return ChainReport(
        len(chained),
        legacy,
        head.seq if head else None,
        head.entry_hash if head else None,
        None,
        contradicted,
    )
