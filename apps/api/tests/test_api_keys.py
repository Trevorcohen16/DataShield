from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.models import APIKey, Organization
from app.services.api_keys import (
    authenticate_api_key,
    create_api_key,
    hash_api_key,
    revoke_api_key,
)


def make_session():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return Session(engine)


def make_organization(session, *, status="active"):
    organization = Organization(
        name="Example Inc",
        slug="example-inc",
        status=status,
    )
    session.add(organization)
    session.flush()
    return organization


def test_key_creation_stores_only_digest_and_returns_secret_once():
    with make_session() as session:
        organization = make_organization(session)
        record, raw_key = create_api_key(
            session,
            organization_id=organization.id,
            name="Production backend",
            scopes={"inspect", "anonymize"},
        )
        assert raw_key.startswith("ds_live_")
        assert record.key_hash == hash_api_key(raw_key)
        assert raw_key != record.key_hash
        assert raw_key not in repr(record)
        assert set(record.scopes) == {"inspect", "anonymize"}


def test_authentication_checks_tenant_scope_and_updates_last_used():
    with make_session() as session:
        organization = make_organization(session)
        record, raw_key = create_api_key(
            session,
            organization_id=organization.id,
            name="Inspection only",
            scopes={"inspect"},
        )
        result = authenticate_api_key(session, raw_key, required_scope="inspect")
        assert result is not None
        assert result.organization_id == organization.id
        assert result.key_id == record.id
        assert authenticate_api_key(
            session, raw_key, required_scope="anonymize"
        ) is None
        assert record.last_used_at is not None


def test_authentication_rejects_unknown_tampered_and_malformed_keys():
    with make_session() as session:
        organization = make_organization(session)
        _, raw_key = create_api_key(
            session,
            organization_id=organization.id,
            name="Backend",
            scopes={"inspect"},
        )
        assert authenticate_api_key(session, None) is None
        assert authenticate_api_key(session, "not-a-key") is None
        assert authenticate_api_key(session, raw_key + "x") is None


def test_authentication_rejects_expired_revoked_and_suspended_credentials():
    with make_session() as session:
        organization = make_organization(session)
        expired_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        expired_record, expired_key = create_api_key(
            session,
            organization_id=organization.id,
            name="Expired",
            scopes={"inspect"},
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        )
        expired_record.expires_at = expired_at
        session.flush()
        assert authenticate_api_key(session, expired_key) is None

        record, raw_key = create_api_key(
            session,
            organization_id=organization.id,
            name="Revocable",
            scopes={"inspect"},
        )
        assert revoke_api_key(session, record.id)
        assert record.revoked_at is not None
        assert not record.is_active
        assert authenticate_api_key(session, raw_key) is None

        _, suspended_key = create_api_key(
            session,
            organization_id=organization.id,
            name="Suspended tenant",
            scopes={"inspect"},
        )
        organization.status = "suspended"
        session.flush()
        assert authenticate_api_key(session, suspended_key) is None


def test_key_creation_rejects_inactive_tenant_and_unknown_scopes():
    with make_session() as session:
        organization = make_organization(session, status="suspended")
        try:
            create_api_key(
                session,
                organization_id=organization.id,
                name="No access",
                scopes={"inspect"},
            )
        except ValueError:
            pass
        else:
            raise AssertionError("Suspended organization must not receive keys")

        organization.status = "active"
        try:
            create_api_key(
                session,
                organization_id=organization.id,
                name="Unknown scope",
                scopes={"admin"},
            )
        except ValueError:
            pass
        else:
            raise AssertionError("Unknown scopes must be rejected")


def test_revocation_returns_false_for_unknown_key():
    with make_session() as session:
        assert not revoke_api_key(session, "missing-key")
