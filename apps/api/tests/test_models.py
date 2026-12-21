from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import Session

from app.db import Base
from app.models import APIKey, AuditEvent, Organization, UsageEvent


def test_organization_and_api_key_schema_support_tenant_isolation():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)

    inspector = inspect(engine)
    assert set(inspector.get_table_names()) == {
        "organizations",
        "api_keys",
        "audit_events",
        "usage_events",
    }

    api_key_columns = {column["name"] for column in inspector.get_columns("api_keys")}
    assert {
        "organization_id",
        "key_prefix",
        "key_hash",
        "scopes",
        "expires_at",
        "revoked_at",
        "last_used_at",
    } <= api_key_columns

    audit_columns = {
        column["name"] for column in inspector.get_columns("audit_events")
    }
    assert {
        "organization_id",
        "actor_type",
        "action",
        "resource_type",
        "resource_id",
        "details",
        "created_at",
    } <= audit_columns
    assert "raw_api_key" not in audit_columns

    usage_columns = {
        column["name"] for column in inspector.get_columns("usage_events")
    }
    assert {
        "organization_id",
        "api_key_id",
        "operation",
        "inspected_characters",
        "duration_ms",
        "created_at",
    } <= usage_columns
    assert not {
        "submitted_text",
        "detected_value",
        "raw_prompt",
    } & usage_columns

    with Session(engine) as session:
        organization = Organization(name="Example", slug="example")
        session.add(organization)
        session.flush()
        credential = APIKey(
            organization_id=organization.id,
            name="Backend integration",
            key_prefix="ds_live_ab12cd34",
            key_hash="a" * 64,
            scopes=["inspect", "anonymize"],
        )
        session.add(credential)
        session.add(
            AuditEvent(
                organization_id=organization.id,
                actor_type="test",
                action="api_key.created",
                resource_type="api_key",
                resource_id=credential.id or "pending",
                details={"key_prefix": "ds_live_ab12cd34"},
            )
        )
        session.commit()

        loaded = session.query(APIKey).one()
        assert loaded.organization.slug == "example"
        assert loaded.key_hash == "a" * 64
        assert loaded.scopes == ["inspect", "anonymize"]
        assert session.query(AuditEvent).one().organization_id == organization.id
