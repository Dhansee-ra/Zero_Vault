"""Tamper-evident hash-chained AuditLog and AuditCheckpoint models."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, PortableJSON, PortableUUID, new_uuid, tz_datetime, utc_now


class AuditLog(Base):
    """Append-only SHA-256 hash-chained audit record.

    Note: Hash chaining makes tampering detectable when verified against a
    trusted checkpoint or full chain walk; it is NOT claimed to be tamper-proof
    against an adversary with full database + checkpoint write access.
    """

    __tablename__ = "audit_logs"

    id: Mapped[uuid.UUID] = mapped_column(PortableUUID, primary_key=True, default=new_uuid)
    sequence_number: Mapped[int] = mapped_column(BigInteger, unique=True, index=True, nullable=False)
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        PortableUUID, ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True
    )
    file_id: Mapped[uuid.UUID | None] = mapped_column(
        PortableUUID, ForeignKey("files.id", ondelete="SET NULL"), index=True, nullable=True
    )
    action: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    source: Mapped[str] = mapped_column(String(32), default="server", nullable=False)
    timestamp: Mapped[datetime] = mapped_column(tz_datetime(), default=utc_now, nullable=False)
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    current_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    event_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata", PortableJSON, default=dict, nullable=False
    )


class AuditCheckpoint(Base):
    """Stores external/secondary anchor checkpoints of the audit chain head."""

    __tablename__ = "audit_checkpoints"

    id: Mapped[uuid.UUID] = mapped_column(PortableUUID, primary_key=True, default=new_uuid)
    sequence_number: Mapped[int] = mapped_column(BigInteger, index=True, nullable=False)
    chain_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    record_count: Mapped[int] = mapped_column(BigInteger, nullable=False)
    external_destination: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(tz_datetime(), default=utc_now, nullable=False)
