"""API credential issuance and verification primitives.

Callers must commit successful mutations using their request-scoped session.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.models import APIKey, Organization

ALLOWED_SCOPES = frozenset({"inspect", "anonymize"})
_DUMMY_DIGEST = "0" * 64


@dataclass(frozen=True, slots=True)
class AuthenticatedAPIKey:
    """Non-secret identity and permissions resolved from a presented key."""

    key_id: str
    organization_id: str
    scopes: frozenset[str]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def hash_api_key(raw_key: str) -> str:
    """Return the SHA-256 hex digest of a high-entropy API credential."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def create_api_key(
    session: Session,
    *,
    organization_id: str,
    name: str,
    scopes: set[str] | frozenset[str],
    expires_at: datetime | None = None,
) -> tuple[APIKey, str]:
    """Create a credential and return its raw value exactly once to the caller."""
    normalized_name = name.strip()
    if not normalized_name or len(normalized_name) > 100:
        raise ValueError("API key name must contain 1 to 100 characters")
    requested_scopes = frozenset(scopes)
    if not requested_scopes or not requested_scopes <= ALLOWED_SCOPES:
        raise ValueError("API key scopes must be inspect and/or anonymize")
    if expires_at is not None:
        if expires_at.tzinfo is None or expires_at.utcoffset() is None:
            raise ValueError("API key expiry must include a timezone")
        if expires_at <= _utc_now():
            raise ValueError("API key expiry must be in the future")

    organization = session.get(Organization, organization_id)
    if organization is None or organization.status != "active":
        raise ValueError("An active organization is required")

    prefix_token = secrets.token_hex(6)
    key_prefix = f"ds_live_{prefix_token}"
    secret = secrets.token_urlsafe(32)
    raw_key = f"{key_prefix}_{secret}"
    record = APIKey(
        organization_id=organization_id,
        name=normalized_name,
        key_prefix=key_prefix,
        key_hash=hash_api_key(raw_key),
        scopes=sorted(requested_scopes),
        is_active=True,
        expires_at=expires_at,
    )
    session.add(record)
    session.flush()
    return record, raw_key


def authenticate_api_key(
    session: Session,
    raw_key: str | None,
    *,
    required_scope: str | None = None,
    now: datetime | None = None,
) -> AuthenticatedAPIKey | None:
    """Resolve and validate a key without ever storing its raw value."""
    if not raw_key:
        hmac.compare_digest(hash_api_key(""), _DUMMY_DIGEST)
        return None

    parts = raw_key.split("_", 3)
    if len(parts) != 4 or parts[0] != "ds" or parts[1] != "live":
        hmac.compare_digest(hash_api_key(raw_key), _DUMMY_DIGEST)
        return None

    key_prefix = f"ds_live_{parts[2]}"
    record = session.scalar(
        select(APIKey)
        .options(joinedload(APIKey.organization))
        .where(APIKey.key_prefix == key_prefix)
    )
    supplied_digest = hash_api_key(raw_key)
    expected_digest = record.key_hash if record is not None else _DUMMY_DIGEST
    digest_matches = hmac.compare_digest(supplied_digest, expected_digest)
    if record is None or not digest_matches:
        return None

    current = now or _utc_now()
    expires_at = record.expires_at
    if expires_at is not None and expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    if (
        not record.is_active
        or record.revoked_at is not None
        or record.organization.status != "active"
        or (expires_at is not None and expires_at <= current)
    ):
        return None

    scopes = frozenset(record.scopes)
    if required_scope is not None and required_scope not in scopes:
        return None

    record.last_used_at = current
    session.flush()
    return AuthenticatedAPIKey(
        key_id=record.id,
        organization_id=record.organization_id,
        scopes=scopes,
    )


def revoke_api_key(session: Session, key_id: str) -> bool:
    """Revoke a credential; return False when it does not exist."""
    record = session.get(APIKey, key_id)
    if record is None:
        return False
    if record.revoked_at is None:
        record.is_active = False
        record.revoked_at = _utc_now()
        session.flush()
    return True
