"""Pydantic schemas for authentication, user profiles, and key backups."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class KeyBundleCreate(BaseModel):
    public_key: str = Field(..., min_length=64, max_length=8192)
    public_key_fingerprint: str | None = Field(default=None, min_length=64, max_length=64)
    encrypted_private_key: str = Field(..., min_length=32, max_length=32768)
    key_derivation_salt: str = Field(..., min_length=8, max_length=128)
    key_derivation_parameters: dict[str, Any]
    private_key_encryption_nonce: str = Field(..., min_length=8, max_length=64)
    key_version: int = Field(default=1, ge=1)


class RecoveryKeyCreate(BaseModel):
    encrypted_private_key: str = Field(..., min_length=32, max_length=32768)
    recovery_salt: str = Field(..., min_length=8, max_length=128)
    recovery_nonce: str = Field(..., min_length=8, max_length=64)
    key_derivation_parameters: dict[str, Any]
    key_version: int = Field(default=1, ge=1)


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: EmailStr
    password: str = Field(..., min_length=10, max_length=128)
    keys: KeyBundleCreate | None = None
    recovery: RecoveryKeyCreate | None = None

    @field_validator("email")
    @classmethod
    def normalize_email(cls, v: EmailStr) -> str:
        return str(v).strip().lower()


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, v: EmailStr) -> str:
        return str(v).strip().lower()


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=10, max_length=128)


class ProfileUpdateRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50, pattern=r"^[a-zA-Z0-9_.-]+$")


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    username: str
    email: EmailStr
    role: str
    is_active: bool
    has_vault_keys: bool = False
    has_recovery_key: bool = False
    created_at: datetime
    updated_at: datetime


class AuthTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserResponse


class PublicKeyResponse(BaseModel):
    user_id: uuid.UUID
    username: str
    email: EmailStr
    public_key: str
    public_key_fingerprint: str
    key_version: int
    created_at: datetime


class KeyBackupResponse(BaseModel):
    user_id: uuid.UUID
    public_key: str
    public_key_fingerprint: str
    encrypted_private_key: str
    key_derivation_salt: str
    key_derivation_parameters: dict[str, Any]
    private_key_encryption_nonce: str
    key_version: int
    created_at: datetime
    recovery: RecoveryKeyCreate | None = None


class KeyBackupUpdateRequest(BaseModel):
    public_key: str = Field(..., min_length=64, max_length=8192)
    public_key_fingerprint: str | None = Field(default=None, min_length=64, max_length=64)
    encrypted_private_key: str = Field(..., min_length=32, max_length=32768)
    key_derivation_salt: str = Field(..., min_length=8, max_length=128)
    key_derivation_parameters: dict[str, Any]
    private_key_encryption_nonce: str = Field(..., min_length=8, max_length=64)
    key_version: int = Field(..., ge=1)
    recovery: RecoveryKeyCreate | None = None
