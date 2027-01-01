"""Folder, FileRecord, FileAccess, UploadSession, Favorite, and StorageQuota models."""

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.models.user import User

from sqlalchemy import (
    BigInteger,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, PortableUUID, new_uuid, tz_datetime, utc_now


class Folder(Base):
    """Encrypted folder hierarchy owned by a user."""

    __tablename__ = "folders"
    __table_args__ = (Index("ix_folders_owner_parent", "owner_id", "parent_id"),)

    id: Mapped[uuid.UUID] = mapped_column(PortableUUID, primary_key=True, default=new_uuid)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        PortableUUID, ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    parent_id: Mapped[uuid.UUID | None] = mapped_column(
        PortableUUID, ForeignKey("folders.id", ondelete="CASCADE"), index=True, nullable=True
    )
    encrypted_name: Mapped[str] = mapped_column(Text, nullable=False)
    name_nonce: Mapped[str] = mapped_column(String(64), nullable=False)
    encrypted_key: Mapped[str] = mapped_column(Text, nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    created_at: Mapped[datetime] = mapped_column(tz_datetime(), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        tz_datetime(), default=utc_now, onupdate=utc_now, nullable=False
    )


class FileRecord(Base):
    """Encrypted file metadata record pointing to a ciphertext object in S3/MinIO."""

    __tablename__ = "files"
    __table_args__ = (
        Index("ix_files_owner_deleted", "owner_id", "deleted_at"),
        Index("ix_files_owner_status", "owner_id", "upload_status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(PortableUUID, primary_key=True, default=new_uuid)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        PortableUUID, ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    folder_id: Mapped[uuid.UUID | None] = mapped_column(
        PortableUUID, ForeignKey("folders.id", ondelete="SET NULL"), index=True, nullable=True
    )
    encrypted_filename: Mapped[str] = mapped_column(Text, nullable=False)
    filename_nonce: Mapped[str] = mapped_column(String(64), nullable=False)
    encrypted_metadata: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_nonce: Mapped[str] = mapped_column(String(64), nullable=False)
    object_key: Mapped[str] = mapped_column(String(512), unique=True, index=True, nullable=False)
    encrypted_file_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    encryption_nonce: Mapped[str] = mapped_column(String(64), nullable=False)
    encryption_version: Mapped[str] = mapped_column(String(20), default="ZV1", nullable=False)
    upload_status: Mapped[str] = mapped_column(String(20), default="pending", nullable=False)
    last_accessed_at: Mapped[datetime | None] = mapped_column(tz_datetime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(tz_datetime(), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        tz_datetime(), default=utc_now, onupdate=utc_now, nullable=False
    )
    deleted_at: Mapped[datetime | None] = mapped_column(tz_datetime(), nullable=True)

    access_entries: Mapped[list["FileAccess"]] = relationship(
        "FileAccess", back_populates="file", cascade="all, delete-orphan"
    )


class FileAccess(Base):
    """Per-user RSA-OAEP-wrapped AES key and access control entry for a file."""

    __tablename__ = "file_access"
    __table_args__ = (
        Index("ix_file_access_recipient_active", "recipient_id", "revoked_at"),
        Index("ix_file_access_file_recipient", "file_id", "recipient_id"),
        # Partial unique index ensures at most one active permission per (file, recipient)
        Index(
            "uq_file_access_active_pair",
            "file_id",
            "recipient_id",
            unique=True,
            postgresql_where=text("revoked_at IS NULL"),
            sqlite_where=text("revoked_at IS NULL"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(PortableUUID, primary_key=True, default=new_uuid)
    file_id: Mapped[uuid.UUID] = mapped_column(
        PortableUUID, ForeignKey("files.id", ondelete="CASCADE"), index=True, nullable=False
    )
    recipient_id: Mapped[uuid.UUID] = mapped_column(
        PortableUUID, ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    recipient_key_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    encrypted_aes_key: Mapped[str] = mapped_column(Text, nullable=False)
    permission: Mapped[str] = mapped_column(String(20), default="read", nullable=False)
    shared_by: Mapped[uuid.UUID] = mapped_column(
        PortableUUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    expires_at: Mapped[datetime | None] = mapped_column(tz_datetime(), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(tz_datetime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(tz_datetime(), default=utc_now, nullable=False)

    file: Mapped["FileRecord"] = relationship("FileRecord", back_populates="access_entries")


class UploadSession(Base):
    """Tracks direct-to-S3 presigned upload lifecycle and quota reservations."""

    __tablename__ = "upload_sessions"
    __table_args__ = (Index("ix_upload_sessions_status_expires", "status", "expires_at"),)

    id: Mapped[uuid.UUID] = mapped_column(PortableUUID, primary_key=True, default=new_uuid)
    user_id: Mapped[uuid.UUID] = mapped_column(
        PortableUUID, ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    file_id: Mapped[uuid.UUID] = mapped_column(
        PortableUUID, ForeignKey("files.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    object_key: Mapped[str] = mapped_column(String(512), unique=True, nullable=False)
    expected_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="initiated", nullable=False)
    expires_at: Mapped[datetime] = mapped_column(tz_datetime(), nullable=False)
    created_at: Mapped[datetime] = mapped_column(tz_datetime(), default=utc_now, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(tz_datetime(), nullable=True)


class Favorite(Base):
    """User-specific favorite file bookmarks."""

    __tablename__ = "favorites"
    __table_args__ = (UniqueConstraint("user_id", "file_id", name="uq_favorites_user_file"),)

    id: Mapped[uuid.UUID] = mapped_column(PortableUUID, primary_key=True, default=new_uuid)
    user_id: Mapped[uuid.UUID] = mapped_column(
        PortableUUID, ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    file_id: Mapped[uuid.UUID] = mapped_column(
        PortableUUID, ForeignKey("files.id", ondelete="CASCADE"), index=True, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(tz_datetime(), default=utc_now, nullable=False)


class StorageQuota(Base):
    """Per-user storage quota tracking (used + pending reserved bytes)."""

    __tablename__ = "storage_quotas"

    id: Mapped[uuid.UUID] = mapped_column(PortableUUID, primary_key=True, default=new_uuid)
    user_id: Mapped[uuid.UUID] = mapped_column(
        PortableUUID, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    quota_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    used_bytes: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    reserved_bytes: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        tz_datetime(), default=utc_now, onupdate=utc_now, nullable=False
    )

    user: Mapped["User"] = relationship("User", back_populates="storage_quota")
