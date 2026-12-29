"""Published malicious-package advisories (OSV MAL-) attached to package versions."""

import uuid
from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packsentinel_core.db import Advisory


class AdvisoryOut(BaseModel):
    id: str
    source: str
    summary: str | None
    published_at: datetime | None
    first_seen_at: datetime

    @classmethod
    def from_row(cls, row: Advisory) -> "AdvisoryOut":
        return cls(
            id=row.advisory_id,
            source=row.source,
            summary=row.summary,
            published_at=row.published_at,
            first_seen_at=row.first_seen_at,
        )


async def advisories_for(
    session: AsyncSession, version_ids: Iterable[uuid.UUID]
) -> dict[uuid.UUID, list[Advisory]]:
    ids = list(set(version_ids))
    out: dict[uuid.UUID, list[Advisory]] = defaultdict(list)
    if not ids:
        return out
    query = (
        select(Advisory).where(Advisory.package_version_id.in_(ids)).order_by(Advisory.advisory_id)
    )
    for row in await session.scalars(query):
        out[row.package_version_id].append(row)
    return out
