"""Pydantic schemas for files, uploads, downloads, folders, sharing, audit logs, and admin."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class UploadInitiateRequest(BaseModel):
    encrypted_file_size: int = Field(..., ge=1, le=50 * 1024 * 1024)
    encrypted_filename: str = Field(..., min_length=4, max_length=8192)
    filename_nonce: str = Field(..., min_length=8, max_length=64)
    encrypted_metadata: str = Field(..., min_length=4, max_length=32768)
    metadata_nonce: str = Field(..., min_length=8, max_length=64)
    encryption_nonce: str = Field(..., min_length=8, max_length=64)
    encryption_version: str = Field(default="ZV1", pattern=r"^ZV[0-9]+$")
    folder_id: uuid.UUID | None = None


class UploadInitiateResponse(BaseModel):
    file_id: uuid.UUID
    upload_session_id: uuid.UUID
    object_key: str
    presigned_upload_url: str
    upload_headers: dict[str, str] = Field(default_factory=dict)
    expires_in: int


class UploadCompleteRequest(BaseModel):
    file_id: uuid.UUID
    upload_session_id: uuid.UUID
    encrypted_aes_key: str = Field(..., min_length=32, max_length=4096)
    recipient_key_version: int = Field(default=1, ge=1)


class FileResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    owner_id: uuid.UUID
    folder_id: uuid.UUID | None
    encrypted_filename: str
    filename_nonce: str
    encrypted_metadata: str
    metadata_nonce: str
    object_key: str
    encrypted_file_size: int
    encryption_nonce: str
    encryption_version: str
    upload_status: str
    encrypted_aes_key: str | None = None
    recipient_key_version: int | None = None
    is_favorite: bool = False
    is_shared: bool = False
    shared_count: int = 0
    permission: str = "owner"
    last_accessed_at: datetime | None = None
    created_at: datetime
    updated_at: datetime
    deleted_at: datetime | None = None


class FileListResponse(BaseModel):
    items: list[FileResponse]
    total: int
    page: int
    page_size: int


class FileUpdateRequest(BaseModel):
    encrypted_filename: str | None = Field(default=None, min_length=4, max_length=8192)
    filename_nonce: str | None = Field(default=None, min_length=8, max_length=64)
    encrypted_metadata: str | None = Field(default=None, min_length=4, max_length=32768)
    metadata_nonce: str | None = Field(default=None, min_length=8, max_length=64)
    folder_id: uuid.UUID | None = None
    clear_folder: bool = False


class DownloadAuthorizeResponse(BaseModel):
    file_id: uuid.UUID
    object_key: str
    presigned_download_url: str
    expires_in: int
    encrypted_aes_key: str
    recipient_key_version: int
    encrypted_filename: str
    filename_nonce: str
    encrypted_metadata: str
    metadata_nonce: str
    encryption_nonce: str
    encryption_version: str
    encrypted_file_size: int


class ShareCreateRequest(BaseModel):
    recipient_email: EmailStr
    encrypted_aes_key: str = Field(..., min_length=32, max_length=4096)
    recipient_key_version: int = Field(..., ge=1)
    permission: str = Field(default="read", pattern=r"^read$")
    expires_at: datetime | None = None

    @field_validator("recipient_email")
    @classmethod
    def normalize_email(cls, v: EmailStr) -> str:
        return str(v).strip().lower()


class FilePermissionResponse(BaseModel):
    id: uuid.UUID
    file_id: uuid.UUID
    recipient_id: uuid.UUID
    recipient_username: str
    recipient_email: EmailStr
    recipient_public_key_fingerprint: str
    recipient_key_version: int
    permission: str
    shared_by: uuid.UUID
    expires_at: datetime | None
    revoked_at: datetime | None
    created_at: datetime


class SharedFileItemResponse(BaseModel):
    file: FileResponse
    permission_id: uuid.UUID
    permission: str
    shared_by_id: uuid.UUID
    shared_by_email: EmailStr
    shared_by_username: str
    recipient_id: uuid.UUID
    recipient_email: EmailStr
    recipient_username: str
    expires_at: datetime | None
    revoked_at: datetime | None
    shared_at: datetime


class FolderCreateRequest(BaseModel):
    parent_id: uuid.UUID | None = None
    encrypted_name: str = Field(..., min_length=4, max_length=8192)
    name_nonce: str = Field(..., min_length=8, max_length=64)
    encrypted_key: str = Field(..., min_length=32, max_length=4096)
    key_version: int = Field(default=1, ge=1)


class FolderUpdateRequest(BaseModel):
    parent_id: uuid.UUID | None = None
    clear_parent: bool = False
    encrypted_name: str | None = Field(default=None, min_length=4, max_length=8192)
    name_nonce: str | None = Field(default=None, min_length=8, max_length=64)


class FolderResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    owner_id: uuid.UUID
    parent_id: uuid.UUID | None
    encrypted_name: str
    name_nonce: str
    encrypted_key: str
    key_version: int
    created_at: datetime
    updated_at: datetime


class StorageUsageResponse(BaseModel):
    quota_bytes: int
    used_bytes: int
    reserved_bytes: int
    available_bytes: int
    active_file_count: int
    trashed_file_count: int
    shared_by_me_count: int
    shared_with_me_count: int


class AuditLogResponse(BaseModel):
    id: uuid.UUID
    sequence_number: int
    user_id: uuid.UUID | None
    file_id: uuid.UUID | None
    action: str
    source: str
    timestamp: datetime
    previous_hash: str
    current_hash: str
    metadata: dict[str, Any]


class AuditLogListResponse(BaseModel):
    items: list[AuditLogResponse]
    total: int
    page: int
    page_size: int


class AuditVerifyResponse(BaseModel):
    valid: bool
    total_records: int
    verified_records: int
    first_broken_sequence: int | None = None
    reason: str | None = None
    head_sequence: int | None = None
    head_hash: str | None = None
    checkpoint_matched: bool | None = None
    latest_checkpoint_sequence: int | None = None


class AdminOverviewResponse(BaseModel):
    total_users: int
    active_users: int
    total_encrypted_files: int
    active_files: int
    trashed_files: int
    total_storage_bytes: int
    total_quota_bytes: int
    failed_auth_attempts_24h: int
    uploads_24h: int
    shares_active_count: int
    audit_integrity: AuditVerifyResponse
    zero_knowledge_guarantee: str
