"""SQLAlchemy declarative base and portable column types."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import JSON, DateTime, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import DeclarativeBase


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(UTC)


# Portable UUID & JSON types: use native PostgreSQL UUID/JSONB in prod,
# and SQLAlchemy generic Uuid/JSON on SQLite during unit tests.
PortableUUID = Uuid(as_uuid=True).with_variant(PG_UUID(as_uuid=True), "postgresql")
PortableJSON = JSON().with_variant(JSONB(), "postgresql")


def new_uuid() -> uuid.UUID:
    return uuid.uuid4()


class Base(DeclarativeBase):
    """Base ORM class for all ZeroVault models."""

    pass


def tz_datetime() -> DateTime:
    return DateTime(timezone=True)
