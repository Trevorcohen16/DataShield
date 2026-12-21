"""PostgreSQL integration tests for the migrated tenant and credential schema.

These tests intentionally use a real PostgreSQL database after Alembic has
applied the production migrations; SQLite unit tests remain fast and isolated.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
import os
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from app.db import get_db
from app.main import app
from app.models import APIKey, AuditEvent, Organization, UsageEvent
from app.services.api_keys import create_api_key, hash_api_key, revoke_api_key


@pytest.fixture
def postgres_database(monkeypatch):
    database_url = os.getenv("DATASHIELD_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("DATASHIELD_TEST_POSTGRES_URL is not configured")

    engine = create_engine(database_url, poolclass=NullPool, pool_pre_ping=True)
    inspector = inspect(engine)
    required_tables = {
        "organizations",
        "api_keys",
        "audit_events",
        "usage_events",
        "alembic_version",
    }
    assert required_tables <= set(inspector.get_table_names()), (
        "PostgreSQL schema is not migrated; run alembic upgrade head first"
    )
    with engine.connect() as connection:
        revision = connection.scalar(text("SELECT version_num FROM alembic_version"))
    assert revision == "0003_usage_events"

    test_session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    def override_get_db():
        session = test_session()
        try:
            yield session
        finally:
            session.close()

    monkeypatch.setenv("DATASHIELD_DATABASE_AUTH_ENABLED", "true")
    admin_key = "datashield-postgres-integration-admin"
    monkeypatch.setenv(
        "DATASHIELD_ADMIN_API_KEY_SHA256",
        hashlib.sha256(admin_key.encode("utf-8")).hexdigest(),
    )
    monkeypatch.delenv("DATASHIELD_REQUIRE_AUTH", raising=False)
    monkeypatch.delenv("DATASHIELD_API_KEY_SHA256", raising=False)
    app.dependency_overrides[get_db] = override_get_db
    try:
        yield engine, test_session, TestClient(app)
    finally:
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def test_postgres_migrations_and_tenant_credentials(postgres_database):
    _engine, test_session, client = postgres_database
    suffix = uuid.uuid4().hex[:12]

    with test_session() as session:
        organization = Organization(
            name="PostgreSQL Integration",
            slug=f"pg-integration-{suffix}",
        )
        other_organization = Organization(
            name="Other Tenant",
            slug=f"pg-other-{suffix}",
        )
        session.add_all([organization, other_organization])
        session.flush()

        key_record, raw_key = create_api_key(
            session,
            organization_id=organization.id,
            name="PostgreSQL inspection key",
            scopes={"inspect"},
        )
        key_id = key_record.id
        organization_id = organization.id
        other_organization_id = other_organization.id
        session.commit()

    try:
        # A second tenant receives its own key and audit event. The admin
        # listing filters must never mix the two organizations' records.
        with test_session() as session:
            _, _other_raw_key = create_api_key(
                session,
                organization_id=other_organization_id,
                name="Other tenant key",
                scopes={"inspect"},
            )
            session.add_all(
                [
                    AuditEvent(
                        organization_id=organization_id,
                        actor_type="admin",
                        action="tenant.one.event",
                        resource_type="organization",
                        resource_id=organization_id,
                        details={"synthetic": True},
                    ),
                    AuditEvent(
                        organization_id=other_organization_id,
                        actor_type="admin",
                        action="tenant.two.event",
                        resource_type="organization",
                        resource_id=other_organization_id,
                        details={"synthetic": True},
                    ),
                ]
            )
            session.commit()

        admin_headers = {
            "X-DataShield-Admin-Key": "datashield-postgres-integration-admin"
        }

        # Bootstrap administration must fail closed without its dedicated
        # credential; customer API keys are never interchangeable with it.
        assert client.get("/api/v1/admin/organizations").status_code == 401
        assert client.get(
            "/api/v1/admin/organizations",
            headers={"X-DataShield-Admin-Key": raw_key},
        ).status_code == 401

        # Exercise issuance through the real admin route and verify that the
        # one-time secret is absent from subsequent metadata responses.
        issued = client.post(
            f"/api/v1/admin/organizations/{other_organization_id}/keys",
            headers=admin_headers,
            json={"name": "Route-issued key", "scopes": ["inspect"]},
        )
        assert issued.status_code == 201
        issued_key = issued.json()["api_key"]
        assert issued_key.startswith("ds_live_")
        issued_key_id = issued.json()["id"]
        second_tenant_keys = client.get(
            f"/api/v1/admin/organizations/{other_organization_id}/keys",
            headers=admin_headers,
        )
        assert second_tenant_keys.status_code == 200
        assert all(
            "api_key" not in item and "key_hash" not in item
            for item in second_tenant_keys.json()
        )
        assert any(item["id"] == issued_key_id for item in second_tenant_keys.json())

        first_tenant_keys = client.get(
            f"/api/v1/admin/organizations/{organization_id}/keys",
            headers=admin_headers,
        )
        assert first_tenant_keys.status_code == 200
        assert {item["id"] for item in first_tenant_keys.json()} == {key_id}

        first_tenant_events = client.get(
            f"/api/v1/admin/audit-events?organization_id={organization_id}",
            headers=admin_headers,
        )
        assert first_tenant_events.status_code == 200
        assert first_tenant_events.json()
        assert {
            item["organization_id"] for item in first_tenant_events.json()
        } == {organization_id}
        assert all(
            item["action"] != "tenant.two.event"
            for item in first_tenant_events.json()
        )

        second_tenant_events = client.get(
            f"/api/v1/admin/audit-events?organization_id={other_organization_id}",
            headers=admin_headers,
        )
        assert second_tenant_events.status_code == 200
        assert {
            item["organization_id"] for item in second_tenant_events.json()
        } == {other_organization_id}
        assert any(
            item["action"] == "tenant.two.event"
            for item in second_tenant_events.json()
        )

        with test_session() as session:
            stored_key = session.get(APIKey, key_id)
            assert stored_key is not None
            assert stored_key.key_hash == hash_api_key(raw_key)
            assert raw_key != stored_key.key_hash
            assert stored_key.organization_id == organization_id
            assert stored_key.organization_id != other_organization_id

        accepted = client.post(
            "/api/v1/inspect",
            headers={"X-API-Key": raw_key},
            json={"text": "safe test content"},
        )
        assert accepted.status_code == 200

        usage = client.get(
            f"/api/v1/admin/organizations/{organization_id}/usage",
            headers=admin_headers,
        )
        assert usage.status_code == 200
        usage_summary = usage.json()
        assert usage_summary["total_requests"] == 1
        assert usage_summary["inspect_requests"] == 1
        assert usage_summary["anonymize_requests"] == 0
        assert usage_summary["inspected_characters"] == len("safe test content")
        assert "safe test content" not in str(usage_summary)

        denied_scope = client.post(
            "/api/v1/anonymize",
            headers={"X-API-Key": raw_key},
            json={"text": "safe test content"},
        )
        assert denied_scope.status_code == 403

        # Database-backed authentication rejects inactive and expired keys.
        with test_session() as session:
            issued_record = session.get(APIKey, issued_key_id)
            assert issued_record is not None
            issued_record.is_active = False
            session.commit()
        inactive = client.post(
            "/api/v1/inspect",
            headers={"X-API-Key": issued_key},
            json={"text": "safe test content"},
        )
        assert inactive.status_code == 401

        with test_session() as session:
            issued_record = session.get(APIKey, issued_key_id)
            assert issued_record is not None
            issued_record.is_active = True
            issued_record.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
            session.commit()
        expired = client.post(
            "/api/v1/inspect",
            headers={"X-API-Key": issued_key},
            json={"text": "safe test content"},
        )
        assert expired.status_code == 401

        with test_session() as session:
            organization = session.get(Organization, organization_id)
            assert organization is not None
            organization.status = "suspended"
            session.commit()

        suspended = client.post(
            "/api/v1/inspect",
            headers={"X-API-Key": raw_key},
            json={"text": "safe test content"},
        )
        assert suspended.status_code == 401

        with test_session() as session:
            organization = session.get(Organization, organization_id)
            assert organization is not None
            organization.status = "active"
            assert revoke_api_key(session, key_id)
            session.commit()

        revoked = client.post(
            "/api/v1/inspect",
            headers={"X-API-Key": raw_key},
            json={"text": "safe test content"},
        )
        assert revoked.status_code == 401

        with test_session() as session:
            session.add(
                AuditEvent(
                    organization_id=organization_id,
                    actor_type="admin",
                    action="integration.test",
                    resource_type="api_key",
                    resource_id=key_id,
                    details={"note": "synthetic integration event"},
                )
            )
            session.commit()
            event = session.scalar(
                select(AuditEvent).where(AuditEvent.action == "integration.test")
            )
            assert event is not None
            assert event.organization_id == organization_id
    finally:
        with test_session() as session:
            session.query(UsageEvent).filter(
                UsageEvent.organization_id.in_(
                    [organization_id, other_organization_id]
                )
            ).delete(synchronize_session=False)
            session.query(AuditEvent).filter(
                AuditEvent.organization_id.in_(
                    [organization_id, other_organization_id]
                )
            ).delete(synchronize_session=False)
            session.query(APIKey).filter(
                APIKey.organization_id.in_(
                    [organization_id, other_organization_id]
                )
            ).delete(synchronize_session=False)
            session.query(Organization).filter(
                Organization.id.in_([organization_id, other_organization_id])
            ).delete(synchronize_session=False)
            session.commit()
