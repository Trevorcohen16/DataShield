"""Add privacy-safe organization usage events.

Revision ID: 0003_usage_events
Revises: 0002_admin_audit_events
"""
from alembic import op
import sqlalchemy as sa

revision = "0003_usage_events"
down_revision = "0002_admin_audit_events"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "usage_events",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("api_key_id", sa.String(length=36), nullable=True),
        sa.Column("operation", sa.String(length=24), nullable=False),
        sa.Column("inspected_characters", sa.Integer(), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id"], ["organizations.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["api_key_id"], ["api_keys.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_usage_events_organization_created",
        "usage_events",
        ["organization_id", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_usage_events_api_key_created",
        "usage_events",
        ["api_key_id", "created_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_usage_events_api_key_created", table_name="usage_events")
    op.drop_index("ix_usage_events_organization_created", table_name="usage_events")
    op.drop_table("usage_events")
