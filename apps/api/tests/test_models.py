from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import Session

from app.db import Base
from app.models import APIKey, Organization


def test_organization_and_api_key_schema_support_tenant_isolation():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)

    inspector = inspect(engine)
    assert set(inspector.get_table_names()) == {"organizations", "api_keys"}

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
        session.commit()

        loaded = session.query(APIKey).one()
        assert loaded.organization.slug == "example"
        assert loaded.key_hash == "a" * 64
        assert loaded.scopes == ["inspect", "anonymize"]
