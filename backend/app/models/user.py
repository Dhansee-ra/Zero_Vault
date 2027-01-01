"""User, UserKey, RecoveryKey, and RefreshSession ORM models."""

import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Any, Optional

if TYPE_CHECKING:
    from app.models.storage import StorageQuota

from sqlalchemy import (
    Boolean,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, PortableJSON, PortableUUID, new_uuid, tz_datetime, utc_now


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(PortableUUID, primary_key=True, default=new_uuid)
    username: Mapped[str] = mapped_column(String(50), unique=True, index=True, nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(20), default="user", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(tz_datetime(), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        tz_datetime(), default=utc_now, onupdate=utc_now, nullable=False
    )

    keys: Mapped[list["UserKey"]] = relationship(
        "UserKey", back_populates="user", cascade="all, delete-orphan"
    )
    recovery_key: Mapped[Optional["RecoveryKey"]] = relationship(
        "RecoveryKey", back_populates="user", uselist=False, cascade="all, delete-orphan"
    )
    storage_quota: Mapped[Optional["StorageQuota"]] = relationship(
        "StorageQuota", back_populates="user", uselist=False, cascade="all, delete-orphan"
    )
    refresh_sessions: Mapped[list["RefreshSession"]] = relationship(
        "RefreshSession", back_populates="user", cascade="all, delete-orphan"
    )


class UserKey(Base):
    """Stores a user's public RSA key and passphrase-encrypted private key backup.

    The backend NEVER receives the vault passphrase or unencrypted private key.
    """

    __tablename__ = "user_keys"
    __table_args__ = (
        UniqueConstraint("user_id", "key_version", name="uq_user_keys_user_version"),
        Index("ix_user_keys_user_active", "user_id", "is_active"),
    )

    id: Mapped[uuid.UUID] = mapped_column(PortableUUID, primary_key=True, default=new_uuid)
    user_id: Mapped[uuid.UUID] = mapped_column(
        PortableUUID, ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    public_key: Mapped[str] = mapped_column(Text, nullable=False)
    public_key_fingerprint: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    encrypted_private_key: Mapped[str] = mapped_column(Text, nullable=False)
    key_derivation_salt: Mapped[str] = mapped_column(String(128), nullable=False)
    key_derivation_parameters: Mapped[dict[str, Any]] = mapped_column(PortableJSON, nullable=False)
    private_key_encryption_nonce: Mapped[str] = mapped_column(String(64), nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(tz_datetime(), default=utc_now, nullable=False)

    user: Mapped["User"] = relationship("User", back_populates="keys")


class RecoveryKey(Base):
    """Optional client-encrypted recovery backup of the user's RSA private key."""

    __tablename__ = "recovery_keys"

    id: Mapped[uuid.UUID] = mapped_column(PortableUUID, primary_key=True, default=new_uuid)
    user_id: Mapped[uuid.UUID] = mapped_column(
        PortableUUID, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    encrypted_private_key: Mapped[str] = mapped_column(Text, nullable=False)
    recovery_salt: Mapped[str] = mapped_column(String(128), nullable=False)
    recovery_nonce: Mapped[str] = mapped_column(String(64), nullable=False)
    key_derivation_parameters: Mapped[dict[str, Any]] = mapped_column(PortableJSON, nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    created_at: Mapped[datetime] = mapped_column(tz_datetime(), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        tz_datetime(), default=utc_now, onupdate=utc_now, nullable=False
    )

    user: Mapped["User"] = relationship("User", back_populates="recovery_key")


class RefreshSession(Base):
    """Stores hashed refresh tokens for rotation, family revocation, and session expiry."""

    __tablename__ = "refresh_sessions"

    id: Mapped[uuid.UUID] = mapped_column(PortableUUID, primary_key=True, default=new_uuid)
    user_id: Mapped[uuid.UUID] = mapped_column(
        PortableUUID, ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    family_id: Mapped[uuid.UUID] = mapped_column(PortableUUID, index=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(tz_datetime(), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(tz_datetime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(tz_datetime(), default=utc_now, nullable=False)
    user_agent: Mapped[str | None] = mapped_column(String(256), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)

    user: Mapped["User"] = relationship("User", back_populates="refresh_sessions")
