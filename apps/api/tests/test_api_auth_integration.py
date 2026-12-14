import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base, get_db
from app.main import app
from app.services.api_keys import create_api_key, revoke_api_key
from app.models import Organization


@pytest.fixture
def database_client(monkeypatch):
    monkeypatch.setenv("DATASHIELD_DATABASE_AUTH_ENABLED", "true")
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
    with test_session() as session:
        organization = Organization(name="Integration Test", slug="integration-test")
        session.add(organization)
        session.flush()
        inspect_record, inspect_key = create_api_key(
            session,
            organization_id=organization.id,
            name="Inspection key",
            scopes={"inspect"},
        )
        anonymize_record, anonymize_key = create_api_key(
            session,
            organization_id=organization.id,
            name="Anonymization key",
            scopes={"anonymize"},
        )
        session.commit()
        ids = (inspect_record.id, anonymize_record.id)

    try:
        yield TestClient(app), inspect_key, anonymize_key, ids, test_session
    finally:
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def test_database_keys_authenticate_and_enforce_scopes(database_client):
    client, inspect_key, anonymize_key, _, _ = database_client

    inspect_response = client.post(
        "/api/v1/inspect",
        headers={"X-API-Key": inspect_key},
        json={"text": "hello"},
    )
    assert inspect_response.status_code == 200

    denied_response = client.post(
        "/api/v1/anonymize",
        headers={"X-API-Key": inspect_key},
        json={"text": "hello"},
    )
    assert denied_response.status_code == 403

    anonymize_response = client.post(
        "/api/v1/anonymize",
        headers={"X-API-Key": anonymize_key},
        json={"text": "Contact jane@example.com"},
    )
    assert anonymize_response.status_code == 200
    assert "jane@example.com" not in anonymize_response.json()["protected_text"]


def test_database_auth_rejects_missing_and_revoked_keys(database_client):
    client, inspect_key, _, ids, test_session = database_client

    missing = client.post("/api/v1/inspect", json={"text": "hello"})
    assert missing.status_code == 401

    with test_session() as session:
        assert revoke_api_key(session, ids[0])
        session.commit()

    revoked = client.post(
        "/api/v1/inspect",
        headers={"X-API-Key": inspect_key},
        json={"text": "hello"},
    )
    assert revoked.status_code == 401


def test_database_auth_does_not_protect_health_endpoint(database_client):
    client, *_ = database_client
    response = client.get("/health")
    assert response.status_code == 200
