"""packsentinel-admin: manage organizations and API keys from the server.

    packsentinel-admin create-org acme
    packsentinel-admin create-key --org acme --name ci --scopes scan:write,scan:read
    packsentinel-admin list-keys --org acme
    packsentinel-admin revoke-key psk_AbCdEfGh

A new key is printed once and never stored; only its hash is. Every change is written to
the audit log with the actor ``admin-cli``.
"""

import argparse
import sys
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from packsentinel_core.apikeys import generate_key, parse_scopes
from packsentinel_core.config import get_settings
from packsentinel_core.db import ApiKey, AuditLog, Organization
from packsentinel_core.db.session import make_session_factory

ACTOR = "admin-cli"


class AdminError(Exception):
    pass


def _org(session: Session, name: str) -> Organization:
    org = session.scalars(select(Organization).where(Organization.name == name)).first()
    if org is None:
        raise AdminError(f"no organization named {name!r}")
    return org


def create_org(session: Session, name: str) -> Organization:
    if session.scalars(select(Organization).where(Organization.name == name)).first():
        raise AdminError(f"organization {name!r} already exists")
    org = Organization(name=name)
    session.add(org)
    session.flush()
    session.add(AuditLog(org_id=org.id, actor=ACTOR, action="org.create", target=name))
    session.commit()
    return org


def create_key(
    session: Session, org_name: str, name: str, scopes: list[str], expires_days: int | None
) -> tuple[ApiKey, str]:
    org = _org(session, org_name)
    try:
        parsed = parse_scopes(scopes)
    except ValueError as exc:
        raise AdminError(str(exc)) from exc
    if not parsed:
        raise AdminError("give at least one scope")
    new = generate_key()
    expires = datetime.now(UTC) + timedelta(days=expires_days) if expires_days else None
    row = ApiKey(
        org_id=org.id,
        name=name,
        prefix=new.prefix,
        key_hash=new.key_hash,
        scopes=[s.value for s in parsed],
        expires_at=expires,
    )
    session.add(row)
    session.add(
        AuditLog(
            org_id=org.id,
            actor=ACTOR,
            action="api_key.create",
            target=new.prefix,
            details={"name": name, "scopes": row.scopes},
        )
    )
    session.commit()
    return row, new.key


def revoke_key(session: Session, prefix: str) -> ApiKey:
    rows = session.scalars(select(ApiKey).where(ApiKey.prefix == prefix)).all()
    if len(rows) != 1:
        raise AdminError(f"{len(rows)} keys match {prefix!r}; expected exactly one")
    (row,) = rows
    if row.revoked_at is None:
        row.revoked_at = datetime.now(UTC)
        session.add(
            AuditLog(org_id=row.org_id, actor=ACTOR, action="api_key.revoke", target=prefix)
        )
        session.commit()
    return row


def list_keys(session: Session, org_name: str) -> list[ApiKey]:
    org = _org(session, org_name)
    return list(
        session.scalars(select(ApiKey).where(ApiKey.org_id == org.id).order_by(ApiKey.created_at))
    )


def run(argv: Sequence[str], sessions: sessionmaker[Session]) -> int:
    parser = argparse.ArgumentParser(
        prog="packsentinel-admin",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("create-org").add_argument("name")
    k = sub.add_parser("create-key")
    k.add_argument("--org", required=True)
    k.add_argument("--name", required=True)
    k.add_argument("--scopes", required=True, help="comma-separated, e.g. scan:write,scan:read")
    k.add_argument("--expires-days", type=int)
    sub.add_parser("list-keys").add_argument("--org", required=True)
    sub.add_parser("revoke-key").add_argument("prefix")
    args = parser.parse_args(argv)

    with sessions() as session:
        try:
            if args.command == "create-org":
                print(f"created organization {create_org(session, args.name).name}")
            elif args.command == "create-key":
                scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
                row, key = create_key(session, args.org, args.name, scopes, args.expires_days)
                print(f"API key {row.prefix} ({', '.join(row.scopes)}). Shown once:")
                print(key)
            elif args.command == "list-keys":
                for row in list_keys(session, args.org):
                    state = "revoked" if row.revoked_at else "active"
                    print(
                        f"{row.prefix}  {row.name:20}  {state:8}  {','.join(row.scopes)}  "
                        f"last used {row.last_used_at or 'never'}"
                    )
            else:
                print(f"revoked {revoke_key(session, args.prefix).prefix}")
        except AdminError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
    return 0


def main() -> int:
    return run(sys.argv[1:], make_session_factory(get_settings()))


if __name__ == "__main__":
    raise SystemExit(main())
