"""Zero-knowledge file sharing, recipient permissions, and revocation endpoints."""

import uuid
from datetime import UTC

from fastapi import APIRouter, Depends, status
from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import (
    AuthorizationError,
    ConflictError,
    NotFoundError,
    ZeroVaultError,
)
from app.database.base import utc_now
from app.database.session import get_db
from app.dependencies.auth import get_current_user
from app.models.storage import FileAccess, FileRecord
from app.models.user import User, UserKey
from app.schemas.files import (
    FilePermissionResponse,
    FileResponse,
    ShareCreateRequest,
    SharedFileItemResponse,
)
from app.services.audit_service import append_audit_log

router = APIRouter(tags=["Sharing"])


@router.post("/files/{file_id}/share", response_model=FilePermissionResponse, status_code=status.HTTP_201_CREATED)
async def share_file(
    file_id: uuid.UUID,
    payload: ShareCreateRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> FilePermissionResponse:
    """Grant encrypted read access to another user by storing their RSA-wrapped AES key."""
    file_rec = await db.get(FileRecord, file_id)
    if file_rec is None or file_rec.upload_status != "completed" or file_rec.deleted_at is not None:
        raise NotFoundError("File not found")
    if file_rec.owner_id != current_user.id:
        raise AuthorizationError("Only the file owner can share this file")

    if payload.expires_at is not None:
        exp = (
            payload.expires_at.replace(tzinfo=UTC)
            if payload.expires_at.tzinfo is None
            else payload.expires_at
        )
        if exp <= utc_now():
            raise ZeroVaultError("Expiration timestamp must be in the future")

    recipient = (
        await db.execute(
            select(User).where(User.email == payload.recipient_email, User.is_active.is_(True))
        )
    ).scalar_one_or_none()
    if recipient is None:
        raise NotFoundError("Recipient user account not found")
    if recipient.id == current_user.id:
        raise ConflictError("Cannot share a file with yourself")

    recipient_key = (
        await db.execute(
            select(UserKey).where(
                UserKey.user_id == recipient.id,
                UserKey.key_version == payload.recipient_key_version,
                UserKey.is_active.is_(True),
            )
        )
    ).scalar_one_or_none()
    if recipient_key is None:
        raise ConflictError("Recipient active key version mismatch; refresh recipient public key")

    existing_active = (
        await db.execute(
            select(FileAccess).where(
                FileAccess.file_id == file_id,
                FileAccess.recipient_id == recipient.id,
                FileAccess.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()

    if existing_active is not None:
        # Update existing active permission cleanly (e.g., extend expiration or update wrapped key)
        existing_active.encrypted_aes_key = payload.encrypted_aes_key
        existing_active.recipient_key_version = payload.recipient_key_version
        existing_active.expires_at = payload.expires_at
        access = existing_active
    else:
        access = FileAccess(
            file_id=file_id,
            recipient_id=recipient.id,
            recipient_key_version=payload.recipient_key_version,
            encrypted_aes_key=payload.encrypted_aes_key,
            permission=payload.permission,
            shared_by=current_user.id,
            expires_at=payload.expires_at,
        )
        db.add(access)

    await append_audit_log(
        db,
        action="FILE_SHARED",
        user_id=current_user.id,
        file_id=file_rec.id,
        metadata={
            "recipient_id": str(recipient.id),
            "recipient_email": recipient.email,
            "recipient_key_version": payload.recipient_key_version,
            "permission": payload.permission,
            "expires_at": payload.expires_at.isoformat() if payload.expires_at else None,
        },
    )
    await db.commit()
    await db.refresh(access)

    return FilePermissionResponse(
        id=access.id,
        file_id=access.file_id,
        recipient_id=recipient.id,
        recipient_username=recipient.username,
        recipient_email=recipient.email,
        recipient_public_key_fingerprint=recipient_key.public_key_fingerprint,
        recipient_key_version=access.recipient_key_version,
        permission=access.permission,
        shared_by=access.shared_by,
        expires_at=access.expires_at,
        revoked_at=access.revoked_at,
        created_at=access.created_at,
    )


@router.get("/files/{file_id}/permissions", response_model=list[FilePermissionResponse])
async def list_file_permissions(
    file_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[FilePermissionResponse]:
    """List sharing history and active recipients for a file (owner only)."""
    file_rec = await db.get(FileRecord, file_id)
    if file_rec is None or file_rec.upload_status != "completed":
        raise NotFoundError("File not found")
    if file_rec.owner_id != current_user.id:
        raise AuthorizationError("Only the file owner can view sharing permissions")

    stmt = (
        select(FileAccess, User)
        .join(User, User.id == FileAccess.recipient_id)
        .where(FileAccess.file_id == file_id, FileAccess.permission != "owner")
        .order_by(FileAccess.created_at.desc())
    )
    rows = (await db.execute(stmt)).all()

    responses: list[FilePermissionResponse] = []
    for access, recipient in rows:
        key_row = (
            await db.execute(
                select(UserKey.public_key_fingerprint)
                .where(
                    UserKey.user_id == recipient.id,
                    UserKey.key_version == access.recipient_key_version,
                )
                .limit(1)
            )
        ).scalar_one_or_none()
        responses.append(
            FilePermissionResponse(
                id=access.id,
                file_id=access.file_id,
                recipient_id=recipient.id,
                recipient_username=recipient.username,
                recipient_email=recipient.email,
                recipient_public_key_fingerprint=key_row or "",
                recipient_key_version=access.recipient_key_version,
                permission=access.permission,
                shared_by=access.shared_by,
                expires_at=access.expires_at,
                revoked_at=access.revoked_at,
                created_at=access.created_at,
            )
        )
    return responses


@router.delete("/files/{file_id}/permissions/{user_id}", status_code=status.HTTP_200_OK)
async def revoke_file_permission(
    file_id: uuid.UUID,
    user_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Revoke a recipient's active access to a file (owner only)."""
    file_rec = await db.get(FileRecord, file_id)
    if file_rec is None:
        raise NotFoundError("File not found")
    if file_rec.owner_id != current_user.id:
        raise AuthorizationError("Only the file owner can revoke sharing permissions")
    if user_id == current_user.id:
        raise ConflictError("Owner access cannot be revoked")

    access = (
        await db.execute(
            select(FileAccess).where(
                FileAccess.file_id == file_id,
                FileAccess.recipient_id == user_id,
                FileAccess.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if access is None:
        raise NotFoundError("Active sharing permission not found for that recipient")

    access.revoked_at = utc_now()
    await append_audit_log(
        db,
        action="FILE_SHARE_REVOKED",
        user_id=current_user.id,
        file_id=file_rec.id,
        metadata={"recipient_id": str(user_id)},
    )
    await db.commit()
    return {
        "success": True,
        "message": (
            "Recipient access revoked. Note: revocation blocks future retrieval "
            "but cannot erase previously downloaded copies."
        ),
    }


@router.get("/shared/with-me", response_model=list[SharedFileItemResponse])
async def list_shared_with_me(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[SharedFileItemResponse]:
    """List files actively shared with the authenticated user."""
    now = utc_now()
    stmt = (
        select(FileAccess, FileRecord, User)
        .join(FileRecord, FileRecord.id == FileAccess.file_id)
        .join(User, User.id == FileAccess.shared_by)
        .where(
            and_(
                FileAccess.recipient_id == current_user.id,
                FileAccess.permission != "owner",
                FileAccess.revoked_at.is_(None),
                or_(FileAccess.expires_at.is_(None), FileAccess.expires_at > now),
                FileRecord.upload_status == "completed",
                FileRecord.deleted_at.is_(None),
            )
        )
        .order_by(FileAccess.created_at.desc())
    )
    rows = (await db.execute(stmt)).all()
    results: list[SharedFileItemResponse] = []
    for access, file_rec, sharer in rows:
        results.append(
            SharedFileItemResponse(
                file=FileResponse(
                    id=file_rec.id,
                    owner_id=file_rec.owner_id,
                    folder_id=file_rec.folder_id,
                    encrypted_filename=file_rec.encrypted_filename,
                    filename_nonce=file_rec.filename_nonce,
                    encrypted_metadata=file_rec.encrypted_metadata,
                    metadata_nonce=file_rec.metadata_nonce,
                    object_key=file_rec.object_key,
                    encrypted_file_size=file_rec.encrypted_file_size,
                    encryption_nonce=file_rec.encryption_nonce,
                    encryption_version=file_rec.encryption_version,
                    upload_status=file_rec.upload_status,
                    encrypted_aes_key=access.encrypted_aes_key,
                    recipient_key_version=access.recipient_key_version,
                    is_shared=True,
                    permission=access.permission,
                    last_accessed_at=file_rec.last_accessed_at,
                    created_at=file_rec.created_at,
                    updated_at=file_rec.updated_at,
                    deleted_at=file_rec.deleted_at,
                ),
                permission_id=access.id,
                permission=access.permission,
                shared_by_id=sharer.id,
                shared_by_email=sharer.email,
                shared_by_username=sharer.username,
                recipient_id=current_user.id,
                recipient_email=current_user.email,
                recipient_username=current_user.username,
                expires_at=access.expires_at,
                revoked_at=access.revoked_at,
                shared_at=access.created_at,
            )
        )
    return results


@router.get("/shared/by-me", response_model=list[SharedFileItemResponse])
async def list_shared_by_me(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[SharedFileItemResponse]:
    """List sharing history (active, expired, and revoked) created by the authenticated user."""
    stmt = (
        select(FileAccess, FileRecord, User)
        .join(FileRecord, FileRecord.id == FileAccess.file_id)
        .join(User, User.id == FileAccess.recipient_id)
        .where(
            and_(
                FileAccess.shared_by == current_user.id,
                FileAccess.permission != "owner",
                FileRecord.upload_status == "completed",
            )
        )
        .order_by(FileAccess.created_at.desc())
    )
    rows = (await db.execute(stmt)).all()

    owner_access_rows = (
        await db.execute(
            select(FileAccess).where(
                FileAccess.recipient_id == current_user.id,
                FileAccess.permission == "owner",
            )
        )
    ).scalars().all()
    owner_keys = {a.file_id: a for a in owner_access_rows}

    results: list[SharedFileItemResponse] = []
    for access, file_rec, recipient in rows:
        own_acc = owner_keys.get(file_rec.id)
        results.append(
            SharedFileItemResponse(
                file=FileResponse(
                    id=file_rec.id,
                    owner_id=file_rec.owner_id,
                    folder_id=file_rec.folder_id,
                    encrypted_filename=file_rec.encrypted_filename,
                    filename_nonce=file_rec.filename_nonce,
                    encrypted_metadata=file_rec.encrypted_metadata,
                    metadata_nonce=file_rec.metadata_nonce,
                    object_key=file_rec.object_key,
                    encrypted_file_size=file_rec.encrypted_file_size,
                    encryption_nonce=file_rec.encryption_nonce,
                    encryption_version=file_rec.encryption_version,
                    upload_status=file_rec.upload_status,
                    encrypted_aes_key=own_acc.encrypted_aes_key if own_acc else None,
                    recipient_key_version=own_acc.recipient_key_version if own_acc else None,
                    is_shared=True,
                    permission="owner",
                    last_accessed_at=file_rec.last_accessed_at,
                    created_at=file_rec.created_at,
                    updated_at=file_rec.updated_at,
                    deleted_at=file_rec.deleted_at,
                ),
                permission_id=access.id,
                permission=access.permission,
                shared_by_id=current_user.id,
                shared_by_email=current_user.email,
                shared_by_username=current_user.username,
                recipient_id=recipient.id,
                recipient_email=recipient.email,
                recipient_username=recipient.username,
                expires_at=access.expires_at,
                revoked_at=access.revoked_at,
                shared_at=access.created_at,
            )
        )
    return results
