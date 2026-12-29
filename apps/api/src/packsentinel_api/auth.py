"""API key authentication and scopes (docs/09, "Authentication").

Every endpoint except the health checks declares the scope it needs. With
``auth_required`` off (local development and the demo), a request without a key acts as
an anonymous principal with every scope and no organization; production refuses to start
that way. A key that is sent is always checked, in every mode.
"""

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packsentinel_api.deps import SessionDep
from packsentinel_core.apikeys import Scope, hash_key, looks_like_key
from packsentinel_core.db import ApiKey, AuditLog

LAST_USED_RESOLUTION = timedelta(minutes=1)  # do not write on every request


@dataclass(frozen=True)
class Principal:
    org_id: uuid.UUID | None
    actor: str  # "key:<prefix>" or "anonymous"
    scopes: frozenset[str]
    key_id: uuid.UUID | None = None

    def can(self, scope: Scope) -> bool:
        return Scope.ADMIN in self.scopes or scope in self.scopes


ANONYMOUS = Principal(None, "anonymous", frozenset(s.value for s in Scope))


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status.HTTP_401_UNAUTHORIZED, detail=detail, headers={"WWW-Authenticate": "Bearer"}
    )


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


async def authenticate(request: Request, session: AsyncSession) -> Principal:
    header = request.headers.get("authorization")
    if not header:
        if request.app.state.settings.auth_required:
            raise _unauthorized("an API key is required")
        return ANONYMOUS
    scheme, _, token = header.partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not looks_like_key(token):
        raise _unauthorized("expected 'Authorization: Bearer psk_...'")
    row = (await session.scalars(select(ApiKey).where(ApiKey.key_hash == hash_key(token)))).first()
    now = datetime.now(UTC)
    if row is None or row.revoked_at is not None:
        raise _unauthorized("unknown or revoked API key")
    if row.expires_at is not None and _aware(row.expires_at) <= now:
        raise _unauthorized("expired API key")
    if row.last_used_at is None or now - _aware(row.last_used_at) >= LAST_USED_RESOLUTION:
        row.last_used_at = now
        await session.commit()
    return Principal(row.org_id, f"key:{row.prefix}", frozenset(row.scopes), row.id)


async def enforce_rate_limit(request: Request, response: Response, principal: Principal) -> None:
    limit: int = request.app.state.settings.rate_limit_per_minute
    if not limit:
        return
    client = request.client.host if request.client else "unknown"
    bucket = f"key:{principal.key_id}" if principal.key_id else f"ip:{client}"
    decision = await request.app.state.limiter.hit(bucket, limit)
    headers = {
        "RateLimit-Limit": str(decision.limit),
        "RateLimit-Remaining": str(decision.remaining),
        "RateLimit-Reset": str(decision.reset_seconds),
    }
    if not decision.allowed:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"rate limit of {limit} requests per minute exceeded",
            headers={**headers, "Retry-After": str(decision.reset_seconds)},
        )
    response.headers.update(headers)


def require(scope: Scope) -> Callable[..., Awaitable[Principal]]:
    async def dependency(request: Request, response: Response, session: SessionDep) -> Principal:
        principal = await authenticate(request, session)
        if not principal.can(scope):
            raise HTTPException(status.HTTP_403_FORBIDDEN, detail=f"missing scope {scope}")
        await enforce_rate_limit(request, response, principal)
        request.state.principal = principal
        return principal

    return dependency


PackageReader = Annotated[Principal, Depends(require(Scope.PACKAGE_READ))]
ScanWriter = Annotated[Principal, Depends(require(Scope.SCAN_WRITE))]
ScanReader = Annotated[Principal, Depends(require(Scope.SCAN_READ))]


def audit(
    session: AsyncSession,
    principal: Principal,
    action: str,
    target: str | None = None,
    **details: Any,
) -> None:
    """Queue an audit entry in the caller's transaction."""
    session.add(
        AuditLog(
            org_id=principal.org_id,
            actor=principal.actor,
            action=action,
            target=target,
            details=details,
        )
    )
