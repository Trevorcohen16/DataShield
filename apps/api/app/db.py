"""Database engine and session configuration."""
from __future__ import annotations

import os
from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    """Base class for DataShield ORM models."""


def _database_url() -> str:
    return os.getenv(
        "DATASHIELD_DATABASE_URL",
        "postgresql+psycopg://datashield:datashield_dev_only@localhost:5432/datashield",
    )


engine = create_engine(_database_url(), pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    """Yield a request-scoped database session."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
