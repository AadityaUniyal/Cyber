"""packsentinel-admin: manage organizations and API keys from the server.

    packsentinel-admin create-org acme
    packsentinel-admin create-key --org acme --name ci --scopes scan:write,scan:read
    packsentinel-admin list-keys --org acme
    packsentinel-admin revoke-key psk_AbCdEfGh
    packsentinel-admin ensure-key --org demo --name dashboard --scopes package:read \
        --seed-env PACKSENTINEL_DEMO_KEY_SEED
    packsentinel-admin verify-audit

ensure-key is for automated deployments: it registers the key derived from a secret seed
in an environment variable (never a command-line argument, which other processes can
read), creating the organization if needed, and does nothing if the key already exists.

A new key is printed once and never stored; only its hash is. Every change is written to
the audit log with the actor ``admin-cli``. verify-audit checks the log's hash chain, exits
1 if an entry was edited, deleted or reordered, and prints the head to record elsewhere.
With ``--checkpoint`` (signed heads from GET /api/v1/audit/checkpoint, kept outside the
database) and ``--key``, it also fails if the chain no longer holds a recorded head:
the log was rebuilt or truncated.
"""

import argparse
import json
import os
import sys
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from packsentinel_core import attestation
from packsentinel_core.apikeys import (
    DISPLAY_PREFIX_LENGTH,
    derive_key,
    generate_key,
    hash_key,
    parse_scopes,
)
from packsentinel_core.config import get_settings
from packsentinel_core.db import ApiKey, AuditLog, Organization, verify_chain
from packsentinel_core.db.audit_chain import checkpoint_of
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


def ensure_key(
    session: Session, org_name: str, name: str, scopes: list[str], key: str
) -> tuple[ApiKey, bool]:
    """Register ``key`` if it is not registered yet. Returns the row and whether it is new."""
    try:
        parsed = parse_scopes(scopes)
    except ValueError as exc:
        raise AdminError(str(exc)) from exc
    if not parsed:
        raise AdminError("give at least one scope")
    digest = hash_key(key)
    existing = session.scalars(select(ApiKey).where(ApiKey.key_hash == digest)).first()
    if existing is not None:
        if existing.revoked_at is not None:
            raise AdminError(f"key {existing.prefix} was revoked; use a new seed")
        return existing, False
    org = session.scalars(select(Organization).where(Organization.name == org_name)).first()
    if org is None:
        org = create_org(session, org_name)
    prefix = key[:DISPLAY_PREFIX_LENGTH]
    row = ApiKey(
        org_id=org.id, name=name, prefix=prefix, key_hash=digest, scopes=[s.value for s in parsed]
    )
    session.add(row)
    session.add(
        AuditLog(
            org_id=org.id,
            actor=ACTOR,
            action="api_key.create",
            target=prefix,
            details={"name": name, "scopes": row.scopes, "derived": True},
        )
    )
    session.commit()
    return row, True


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


def load_checkpoints(paths: Sequence[Path], key_path: Path | None) -> list[tuple[int, str]]:
    """Signed checkpoints as (seq, hash); AdminError unless each verifies under the key."""
    if not paths:
        return []
    if key_path is None:
        raise AdminError("--checkpoint needs --key, the public key that signed it")
    try:
        public = attestation.load_public_pem(key_path.read_bytes())
        return [
            checkpoint_of(
                attestation.verify(json.loads(p.read_text(encoding="utf-8")), public).statement
            )
            for p in paths
        ]
    except (OSError, ValueError, attestation.VerificationError) as exc:
        raise AdminError(f"checkpoint not verified: {exc}") from exc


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
    e = sub.add_parser("ensure-key")
    e.add_argument("--org", required=True)
    e.add_argument("--name", required=True)
    e.add_argument("--scopes", required=True)
    e.add_argument("--seed-env", required=True, help="environment variable holding the seed")
    v = sub.add_parser("verify-audit", help="check the audit log's hash chain")
    v.add_argument("--checkpoint", type=Path, action="append", default=[])
    v.add_argument("--key", type=Path, help="PEM public key that signed the checkpoints")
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
            elif args.command == "ensure-key":
                seed = os.environ.get(args.seed_env, "")
                try:
                    key = derive_key(seed)
                except ValueError as exc:
                    raise AdminError(f"{args.seed_env}: {exc}") from exc
                scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
                row, created = ensure_key(session, args.org, args.name, scopes, key)
                print(f"{'registered' if created else 'already registered'}: {row.prefix}")
            elif args.command == "verify-audit":
                checkpoints = load_checkpoints(args.checkpoint, args.key)
                report = verify_chain(session.scalars(select(AuditLog)), checkpoints)
                if report.broken_at is not None:
                    raise AdminError(
                        f"audit chain broken at entry {report.broken_at}: an entry was "
                        "edited, deleted or reordered"
                    )
                if report.contradicted:
                    seqs = ", ".join(map(str, report.contradicted))
                    raise AdminError(
                        f"audit chain contradicts recorded head(s) {seqs}: the log was "
                        "rebuilt or truncated"
                    )
                print(
                    f"audit chain intact: {report.entries} entries"
                    + (f", {report.legacy} older unchained" if report.legacy else "")
                )
                if checkpoints:
                    print(f"consistent with {len(checkpoints)} recorded checkpoint(s)")
                if report.head_seq is not None:
                    print(f"head: {report.head_seq} {report.head_hash}")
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
