import hashlib
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base, get_db
from app.main import app
from app.models import APIKey, AuditEvent, UsageEvent

ADMIN_KEY = "datashield-test-admin-secret"


@pytest.fixture
def admin_client(monkeypatch):
    monkeypatch.setenv("DATASHIELD_DATABASE_AUTH_ENABLED", "true")
    monkeypatch.setenv(
        "DATASHIELD_ADMIN_API_KEY_SHA256",
        hashlib.sha256(ADMIN_KEY.encode("utf-8")).hexdigest(),
    )
    monkeypatch.delenv("DATASHIELD_REQUIRE_AUTH", raising=False)
    monkeypatch.delenv("DATASHIELD_API_KEY_SHA256", raising=False)

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    test_session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    def override_get_db():
        session = test_session()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        yield TestClient(app), test_session
    finally:
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def admin_headers():
    return {"X-DataShield-Admin-Key": ADMIN_KEY}


def test_admin_routes_reject_missing_or_incorrect_admin_credential(admin_client):
    client, _ = admin_client
    payload = {"name": "Acme", "slug": "acme"}

    missing = client.post("/api/v1/admin/organizations", json=payload)
    assert missing.status_code == 401

    incorrect = client.post(
        "/api/v1/admin/organizations",
        headers={"X-DataShield-Admin-Key": "wrong"},
        json=payload,
    )
    assert incorrect.status_code == 401


def test_admin_can_create_organization_issue_and_revoke_key(admin_client):
    client, test_session = admin_client
    created = client.post(
        "/api/v1/admin/organizations",
        headers=admin_headers(),
        json={"name": "Acme Incorporated", "slug": "acme-inc"},
    )
    assert created.status_code == 201
    organization_id = created.json()["id"]

    duplicate = client.post(
        "/api/v1/admin/organizations",
        headers=admin_headers(),
        json={"name": "Another Acme", "slug": "acme-inc"},
    )
    assert duplicate.status_code == 409

    issued = client.post(
        f"/api/v1/admin/organizations/{organization_id}/keys",
        headers=admin_headers(),
        json={"name": "Production integration", "scopes": ["inspect"]},
    )
    assert issued.status_code == 201
    response_data = issued.json()
    raw_key = response_data["api_key"]
    key_id = response_data["id"]
    assert raw_key.startswith("ds_live_")
    assert response_data["warning"] == "Copy this API key now. It will not be shown again."

    with test_session() as session:
        key_record = session.get(APIKey, key_id)
        events = session.scalars(
            select(AuditEvent).where(AuditEvent.organization_id == organization_id)
        ).all()
        assert key_record is not None
        assert key_record.key_hash != raw_key
        assert all(raw_key not in str(event.details) for event in events)
        assert {event.action for event in events} == {
            "organization.created",
            "api_key.created",
        }

    accepted = client.post(
        "/api/v1/inspect",
        headers={"X-API-Key": raw_key},
        json={"text": "hello"},
    )
    assert accepted.status_code == 200

    revoked = client.delete(
        f"/api/v1/admin/keys/{key_id}",
        headers=admin_headers(),
    )
    assert revoked.status_code == 200
    assert revoked.json()["revoked"] is True

    rejected = client.post(
        "/api/v1/inspect",
        headers={"X-API-Key": raw_key},
        json={"text": "hello"},
    )
    assert rejected.status_code == 401

    with test_session() as session:
        actions = session.scalars(
            select(AuditEvent.action).where(AuditEvent.organization_id == organization_id)
        ).all()
        assert actions.count("api_key.revoked") == 1


def test_admin_auth_fails_closed_when_not_configured(admin_client, monkeypatch):
    client, _ = admin_client
    monkeypatch.delenv("DATASHIELD_ADMIN_API_KEY_SHA256", raising=False)
    response = client.post(
        "/api/v1/admin/organizations",
        headers=admin_headers(),
        json={"name": "Acme", "slug": "acme"},
    )
    assert response.status_code == 503


def test_organization_slug_validation_rejects_unsafe_values(admin_client):
    client, _ = admin_client
    response = client.post(
        "/api/v1/admin/organizations",
        headers=admin_headers(),
        json={"name": "Bad slug", "slug": "Bad Slug!"},
    )
    assert response.status_code == 422


def test_admin_listing_returns_safe_organization_and_key_metadata(admin_client):
    client, _ = admin_client
    created = client.post(
        "/api/v1/admin/organizations",
        headers=admin_headers(),
        json={"name": "Metadata Test", "slug": "metadata-test"},
    )
    assert created.status_code == 201
    organization_id = created.json()["id"]

    issued = client.post(
        f"/api/v1/admin/organizations/{organization_id}/keys",
        headers=admin_headers(),
        json={"name": "Read-only metadata test", "scopes": ["inspect"]},
    )
    assert issued.status_code == 201
    raw_key = issued.json()["api_key"]

    organizations = client.get(
        "/api/v1/admin/organizations?limit=10&offset=0",
        headers=admin_headers(),
    )
    assert organizations.status_code == 200
    assert any(item["id"] == organization_id for item in organizations.json())

    keys = client.get(
        f"/api/v1/admin/organizations/{organization_id}/keys",
        headers=admin_headers(),
    )
    assert keys.status_code == 200
    assert len(keys.json()) == 1
    key_metadata = keys.json()[0]
    assert key_metadata["name"] == "Read-only metadata test"
    assert "api_key" not in key_metadata
    assert "key_hash" not in key_metadata
    assert raw_key not in str(key_metadata)

    missing = client.get(
        "/api/v1/admin/organizations/00000000-0000-4000-8000-000000000000/keys",
        headers=admin_headers(),
    )
    assert missing.status_code == 404



def test_audit_event_listing_is_paginated_filtered_and_omits_details(admin_client):
    client, test_session = admin_client
    created = client.post(
        "/api/v1/admin/organizations",
        headers=admin_headers(),
        json={"name": "Audit Listing", "slug": "audit-listing"},
    )
    assert created.status_code == 201
    organization_id = created.json()["id"]

    issued = client.post(
        f"/api/v1/admin/organizations/{organization_id}/keys",
        headers=admin_headers(),
        json={"name": "Audit key", "scopes": ["inspect"]},
    )
    assert issued.status_code == 201

    response = client.get(
        f"/api/v1/admin/audit-events?organization_id={organization_id}&limit=1",
        headers=admin_headers(),
    )
    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["action"] == "api_key.created"
    assert "details" not in response.json()[0]
    assert "api_key" not in response.json()[0]
    assert "key_hash" not in response.json()[0]

    filtered = client.get(
        f"/api/v1/admin/audit-events?organization_id={organization_id}&action=organization.created",
        headers=admin_headers(),
    )
    assert filtered.status_code == 200
    assert len(filtered.json()) == 1
    assert filtered.json()[0]["action"] == "organization.created"

    invalid_limit = client.get(
        "/api/v1/admin/audit-events?limit=101",
        headers=admin_headers(),
    )
    assert invalid_limit.status_code == 422

    with test_session() as session:
        event = session.scalars(
            select(AuditEvent).where(AuditEvent.organization_id == organization_id)
        ).first()
        assert event is not None
        assert event.details

def test_organization_usage_is_aggregated_filtered_and_tenant_scoped(admin_client):
    client, test_session = admin_client
    first = client.post(
        "/api/v1/admin/organizations",
        headers=admin_headers(),
        json={"name": "Usage One", "slug": "usage-one"},
    )
    second = client.post(
        "/api/v1/admin/organizations",
        headers=admin_headers(),
        json={"name": "Usage Two", "slug": "usage-two"},
    )
    assert first.status_code == 201
    assert second.status_code == 201
    first_id = first.json()["id"]
    second_id = second.json()["id"]

    now = datetime.now(timezone.utc)
    start = now - timedelta(days=2)
    middle = now - timedelta(days=1)
    end = now - timedelta(hours=1)
    with test_session() as session:
        session.add_all([
            UsageEvent(
                organization_id=first_id,
                operation="inspect",
                inspected_characters=100,
                duration_ms=10,
                created_at=start,
            ),
            UsageEvent(
                organization_id=first_id,
                operation="anonymize",
                inspected_characters=300,
                duration_ms=30,
                created_at=middle,
            ),
            UsageEvent(
                organization_id=second_id,
                operation="inspect",
                inspected_characters=999,
                duration_ms=99,
                created_at=middle,
            ),
        ])
        session.commit()

    response = client.get(
        f"/api/v1/admin/organizations/{first_id}/usage",
        headers=admin_headers(),
    )
    assert response.status_code == 200
    assert response.json()["organization_id"] == first_id
    assert response.json()["total_requests"] == 2
    assert response.json()["inspect_requests"] == 1
    assert response.json()["anonymize_requests"] == 1
    assert response.json()["inspected_characters"] == 400
    assert response.json()["average_duration_ms"] == 20.0

    filtered = client.get(
        f"/api/v1/admin/organizations/{first_id}/usage"
        f"?period_start={middle.isoformat().replace('+00:00', 'Z')}"
        f"&period_end={end.isoformat().replace('+00:00', 'Z')}",
        headers=admin_headers(),
    )
    assert filtered.status_code == 200
    assert filtered.json()["total_requests"] == 1
    assert filtered.json()["inspect_requests"] == 0
    assert filtered.json()["anonymize_requests"] == 1
    assert filtered.json()["inspected_characters"] == 300

    empty_period = client.get(
        f"/api/v1/admin/organizations/{first_id}/usage"
        f"?period_start={(now + timedelta(days=1)).isoformat().replace('+00:00', 'Z')}",
        headers=admin_headers(),
    )
    assert empty_period.status_code == 200
    assert empty_period.json()["total_requests"] == 0
    assert empty_period.json()["inspected_characters"] == 0

    missing = client.get(
        "/api/v1/admin/organizations/00000000-0000-4000-8000-000000000000/usage",
        headers=admin_headers(),
    )
    assert missing.status_code == 404


def test_organization_usage_rejects_reversed_period(admin_client):
    client, _ = admin_client
    created = client.post(
        "/api/v1/admin/organizations",
        headers=admin_headers(),
        json={"name": "Usage Dates", "slug": "usage-dates"},
    )
    organization_id = created.json()["id"]
    response = client.get(
        f"/api/v1/admin/organizations/{organization_id}/usage"
        "?period_start=2026-12-20T00:00:00Z&period_end=2026-12-01T00:00:00Z",
        headers=admin_headers(),
    )
    assert response.status_code == 422

