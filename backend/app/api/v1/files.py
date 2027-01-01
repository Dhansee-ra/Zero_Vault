"""Encrypted file upload, download, lifecycle, favorites, and trash management APIs."""

import uuid
from datetime import UTC, timedelta

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.exceptions import (
    AuthorizationError,
    ConflictError,
    NotFoundError,
    QuotaExceededError,
    ZeroVaultError,
)
from app.database.base import utc_now
from app.database.session import get_db
from app.dependencies.auth import get_current_user
from app.models.storage import (
    Favorite,
    FileAccess,
    FileRecord,
    Folder,
    StorageQuota,
    UploadSession,
)
from app.models.user import User
from app.schemas.files import (
    DownloadAuthorizeResponse,
    FileListResponse,
    FileResponse,
    FileUpdateRequest,
    UploadCompleteRequest,
    UploadInitiateRequest,
    UploadInitiateResponse,
)
from app.services.audit_service import append_audit_log
from app.services.storage_service import get_storage_service

router = APIRouter(prefix="/files", tags=["Files"])


async def _release_expired_uploads_for_user(db: AsyncSession, user_id: uuid.UUID) -> int:
    """Clean up expired pending upload sessions and release reserved quota bytes."""
    now = utc_now()
    expired_sessions = list(
        (
            await db.execute(
                select(UploadSession).where(
                    UploadSession.user_id == user_id,
                    UploadSession.status == "initiated",
                    UploadSession.expires_at <= now,
                )
            )
        )
        .scalars()
        .all()
    )
    if not expired_sessions:
        return 0

    released_bytes = 0
    storage = get_storage_service()
    for sess in expired_sessions:
        sess.status = "expired"
        released_bytes += sess.expected_size
        file_rec = await db.get(FileRecord, sess.file_id)
        if file_rec is not None and file_rec.upload_status == "pending":
            file_rec.upload_status = "abandoned"
            try:
                storage.delete_object(file_rec.object_key)
            except Exception:
                pass

    quota = (
        await db.execute(select(StorageQuota).where(StorageQuota.user_id == user_id))
    ).scalar_one_or_none()
    if quota is not None:
        quota.reserved_bytes = max(0, quota.reserved_bytes - released_bytes)

    return len(expired_sessions)


async def _get_user_access_for_file(
    db: AsyncSession, file_id: uuid.UUID, user_id: uuid.UUID
) -> tuple[FileRecord, FileAccess]:
    """Verify object-level authorization for owner or active non-expired recipient."""
    file_rec = await db.get(FileRecord, file_id)
    if file_rec is None or file_rec.upload_status != "completed" or file_rec.deleted_at is not None:
        raise NotFoundError("File not found")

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
        raise AuthorizationError("You do not have permission to access this file")

    if access.expires_at is not None:
        exp = (
            access.expires_at.replace(tzinfo=UTC)
            if access.expires_at.tzinfo is None
            else access.expires_at
        )
        if exp <= utc_now():
            raise AuthorizationError("Your shared access to this file has expired")

    return file_rec, access


async def _serialize_file_list(
    db: AsyncSession,
    user_id: uuid.UUID,
    files: list[FileRecord],
) -> list[FileResponse]:
    if not files:
        return []
    file_ids = [f.id for f in files]

    access_rows = (
        await db.execute(
            select(FileAccess).where(
                FileAccess.file_id.in_(file_ids),
                FileAccess.recipient_id == user_id,
                FileAccess.revoked_at.is_(None),
            )
        )
    ).scalars().all()
    access_by_file: dict[uuid.UUID, FileAccess] = {a.file_id: a for a in access_rows}

    fav_rows = (
        await db.execute(
            select(Favorite.file_id).where(
                Favorite.user_id == user_id,
                Favorite.file_id.in_(file_ids),
            )
        )
    ).scalars().all()
    fav_set = set(fav_rows)

    now = utc_now()
    share_counts_rows = (
        await db.execute(
            select(FileAccess.file_id, func.count(FileAccess.id))
            .where(
                FileAccess.file_id.in_(file_ids),
                FileAccess.permission != "owner",
                FileAccess.revoked_at.is_(None),
                or_(FileAccess.expires_at.is_(None), FileAccess.expires_at > now),
            )
            .group_by(FileAccess.file_id)
        )
    ).all()
    share_counts = {fid: int(cnt) for fid, cnt in share_counts_rows}

    responses: list[FileResponse] = []
    for f in files:
        acc = access_by_file.get(f.id)
        sc = share_counts.get(f.id, 0)
        responses.append(
            FileResponse(
                id=f.id,
                owner_id=f.owner_id,
                folder_id=f.folder_id,
                encrypted_filename=f.encrypted_filename,
                filename_nonce=f.filename_nonce,
                encrypted_metadata=f.encrypted_metadata,
                metadata_nonce=f.metadata_nonce,
                object_key=f.object_key,
                encrypted_file_size=f.encrypted_file_size,
                encryption_nonce=f.encryption_nonce,
                encryption_version=f.encryption_version,
                upload_status=f.upload_status,
                encrypted_aes_key=acc.encrypted_aes_key if acc else None,
                recipient_key_version=acc.recipient_key_version if acc else None,
                is_favorite=f.id in fav_set,
                is_shared=sc > 0,
                shared_count=sc,
                permission=acc.permission if acc else ("owner" if f.owner_id == user_id else "read"),
                last_accessed_at=f.last_accessed_at,
                created_at=f.created_at,
                updated_at=f.updated_at,
                deleted_at=f.deleted_at,
            )
        )
    return responses


@router.post("/upload/initiate", response_model=UploadInitiateResponse, status_code=status.HTTP_201_CREATED)
async def initiate_upload(
    payload: UploadInitiateRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> UploadInitiateResponse:
    """Reserve storage quota and issue a short-lived presigned direct-to-S3 PUT URL."""
    settings = get_settings()
    if payload.encrypted_file_size > settings.max_file_size_bytes:
        raise ZeroVaultError(
            f"Encrypted file size exceeds maximum allowed limit of {settings.max_file_size_bytes} bytes",
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            error_code="file_too_large",
        )

    if payload.folder_id is not None:
        folder = await db.get(Folder, payload.folder_id)
        if folder is None or folder.owner_id != current_user.id:
            raise NotFoundError("Target folder not found")

    await _release_expired_uploads_for_user(db, current_user.id)

    quota_stmt = select(StorageQuota).where(StorageQuota.user_id == current_user.id)
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        quota_stmt = quota_stmt.with_for_update()
    quota = (await db.execute(quota_stmt)).scalar_one_or_none()
    if quota is None:
        quota = StorageQuota(
            user_id=current_user.id,
            quota_bytes=settings.default_user_quota_bytes,
            used_bytes=0,
            reserved_bytes=0,
        )
        db.add(quota)
        await db.flush()

    projected = quota.used_bytes + quota.reserved_bytes + payload.encrypted_file_size
    if projected > quota.quota_bytes:
        raise QuotaExceededError(
            f"Upload requires {payload.encrypted_file_size} bytes, exceeding remaining storage quota"
        )

    file_id = uuid.uuid4()
    # Random opaque object key prevents leaking filenames or structure to object storage
    object_key = f"vault/{current_user.id}/{uuid.uuid4().hex}"

    file_rec = FileRecord(
        id=file_id,
        owner_id=current_user.id,
        folder_id=payload.folder_id,
        encrypted_filename=payload.encrypted_filename,
        filename_nonce=payload.filename_nonce,
        encrypted_metadata=payload.encrypted_metadata,
        metadata_nonce=payload.metadata_nonce,
        object_key=object_key,
        encrypted_file_size=payload.encrypted_file_size,
        encryption_nonce=payload.encryption_nonce,
        encryption_version=payload.encryption_version,
        upload_status="pending",
    )
    db.add(file_rec)
    await db.flush()

    now = utc_now()
    session_id = uuid.uuid4()
    upload_session = UploadSession(
        id=session_id,
        user_id=current_user.id,
        file_id=file_id,
        object_key=object_key,
        expected_size=payload.encrypted_file_size,
        status="initiated",
        expires_at=now + timedelta(seconds=settings.upload_session_expire_seconds),
    )
    db.add(upload_session)
    quota.reserved_bytes += payload.encrypted_file_size

    storage = get_storage_service()
    presigned_url = storage.generate_presigned_upload_url(
        object_key=object_key,
        content_length=payload.encrypted_file_size,
    )

    await db.commit()

    return UploadInitiateResponse(
        file_id=file_id,
        upload_session_id=session_id,
        object_key=object_key,
        presigned_upload_url=presigned_url,
        upload_headers={"Content-Type": "application/octet-stream"},
        expires_in=settings.presigned_url_expire_seconds,
    )


@router.post("/upload/complete", response_model=FileResponse)
async def complete_upload(
    payload: UploadCompleteRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> FileResponse:
    """Verify ciphertext exists in S3/MinIO with expected byte length and finalize file record."""
    upload_session = await db.get(UploadSession, payload.upload_session_id)
    if (
        upload_session is None
        or upload_session.user_id != current_user.id
        or upload_session.file_id != payload.file_id
    ):
        raise NotFoundError("Upload session not found")

    if upload_session.status != "initiated":
        raise ConflictError(f"Upload session is already in state '{upload_session.status}'")

    exp = (
        upload_session.expires_at.replace(tzinfo=UTC)
        if upload_session.expires_at.tzinfo is None
        else upload_session.expires_at
    )
    if exp <= utc_now():
        await _release_expired_uploads_for_user(db, current_user.id)
        await db.commit()
        raise ZeroVaultError("Upload session has expired", status.HTTP_410_GONE, "upload_expired")

    file_rec = await db.get(FileRecord, payload.file_id)
    if file_rec is None or file_rec.owner_id != current_user.id:
        raise NotFoundError("File record not found")

    storage = get_storage_service()
    obj_meta = storage.head_object(file_rec.object_key)
    if obj_meta.content_length != upload_session.expected_size:
        raise ZeroVaultError(
            (
                f"Uploaded object size ({obj_meta.content_length} bytes) does not match "
                f"declared size ({upload_session.expected_size} bytes)"
            ),
            status_code=status.HTTP_400_BAD_REQUEST,
            error_code="upload_size_mismatch",
        )

    now = utc_now()
    upload_session.status = "completed"
    upload_session.completed_at = now
    file_rec.upload_status = "completed"

    owner_access = FileAccess(
        file_id=file_rec.id,
        recipient_id=current_user.id,
        recipient_key_version=payload.recipient_key_version,
        encrypted_aes_key=payload.encrypted_aes_key,
        permission="owner",
        shared_by=current_user.id,
    )
    db.add(owner_access)

    quota = (
        await db.execute(select(StorageQuota).where(StorageQuota.user_id == current_user.id))
    ).scalar_one_or_none()
    if quota is not None:
        quota.reserved_bytes = max(0, quota.reserved_bytes - upload_session.expected_size)
        quota.used_bytes += upload_session.expected_size

    await append_audit_log(
        db,
        action="FILE_UPLOADED",
        user_id=current_user.id,
        file_id=file_rec.id,
        metadata={
            "object_key": file_rec.object_key,
            "encrypted_file_size": file_rec.encrypted_file_size,
            "encryption_version": file_rec.encryption_version,
        },
    )
    await db.commit()
    await db.refresh(file_rec)

    serialized = await _serialize_file_list(db, current_user.id, [file_rec])
    return serialized[0]


@router.get("", response_model=FileListResponse)
async def list_files(
    folder_id: uuid.UUID | None = Query(default=None),
    favorites_only: bool = Query(default=False),
    recent_only: bool = Query(default=False),
    trashed_only: bool = Query(default=False),
    sort_by: str = Query(default="created_at", pattern=r"^(created_at|updated_at|encrypted_file_size|last_accessed_at)$"),
    sort_order: str = Query(default="desc", pattern=r"^(asc|desc)$"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> FileListResponse:
    """List authenticated user's completed files with pagination, folder, favorites, recent, and trash filters."""
    conditions = [
        FileRecord.owner_id == current_user.id,
        FileRecord.upload_status == "completed",
    ]
    if trashed_only:
        conditions.append(FileRecord.deleted_at.is_not(None))
    else:
        conditions.append(FileRecord.deleted_at.is_(None))

    if folder_id is not None and not trashed_only:
        conditions.append(FileRecord.folder_id == folder_id)

    if favorites_only and not trashed_only:
        fav_sub = select(Favorite.file_id).where(Favorite.user_id == current_user.id)
        conditions.append(FileRecord.id.in_(fav_sub))

    if recent_only and not trashed_only:
        conditions.append(or_(FileRecord.last_accessed_at.is_not(None), FileRecord.updated_at.is_not(None)))

    total = int(
        (await db.scalar(select(func.count(FileRecord.id)).where(and_(*conditions)))) or 0
    )

    sort_col = getattr(FileRecord, sort_by)
    order_clause = sort_col.asc() if sort_order == "asc" else sort_col.desc()
    stmt = (
        select(FileRecord)
        .where(and_(*conditions))
        .order_by(order_clause, FileRecord.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    rows = list((await db.execute(stmt)).scalars().all())
    items = await _serialize_file_list(db, current_user.id, rows)
    return FileListResponse(items=items, total=total, page=page, page_size=page_size)


@router.get("/{file_id}", response_model=FileResponse)
async def get_file(
    file_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> FileResponse:
    """Retrieve file metadata and caller's wrapped AES key (owner or active recipient)."""
    file_rec, _ = await _get_user_access_for_file(db, file_id, current_user.id)
    serialized = await _serialize_file_list(db, current_user.id, [file_rec])
    return serialized[0]


@router.get("/{file_id}/download", response_model=DownloadAuthorizeResponse)
async def authorize_download(
    file_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> DownloadAuthorizeResponse:
    """Authorize download, return wrapped AES key + short-lived presigned GET URL."""
    settings = get_settings()
    file_rec, access = await _get_user_access_for_file(db, file_id, current_user.id)

    storage = get_storage_service()
    presigned_url = storage.generate_presigned_download_url(file_rec.object_key)

    file_rec.last_accessed_at = utc_now()
    await append_audit_log(
        db,
        action="FILE_DOWNLOAD_AUTHORIZED",
        user_id=current_user.id,
        file_id=file_rec.id,
        metadata={
            "permission": access.permission,
            "recipient_key_version": access.recipient_key_version,
            "note": "Backend authorized ciphertext download; client decryption outcome is local-only.",
        },
    )
    await db.commit()

    return DownloadAuthorizeResponse(
        file_id=file_rec.id,
        object_key=file_rec.object_key,
        presigned_download_url=presigned_url,
        expires_in=settings.presigned_url_expire_seconds,
        encrypted_aes_key=access.encrypted_aes_key,
        recipient_key_version=access.recipient_key_version,
        encrypted_filename=file_rec.encrypted_filename,
        filename_nonce=file_rec.filename_nonce,
        encrypted_metadata=file_rec.encrypted_metadata,
        metadata_nonce=file_rec.metadata_nonce,
        encryption_nonce=file_rec.encryption_nonce,
        encryption_version=file_rec.encryption_version,
        encrypted_file_size=file_rec.encrypted_file_size,
    )


@router.patch("/{file_id}", response_model=FileResponse)
async def update_file(
    file_id: uuid.UUID,
    payload: FileUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> FileResponse:
    """Rename (re-encrypted filename/metadata) or move a file (owner only)."""
    file_rec = await db.get(FileRecord, file_id)
    if file_rec is None or file_rec.upload_status != "completed" or file_rec.deleted_at is not None:
        raise NotFoundError("File not found")
    if file_rec.owner_id != current_user.id:
        raise AuthorizationError("Only the file owner can modify file metadata")

    if payload.encrypted_filename is not None:
        if payload.filename_nonce is None:
            raise ZeroVaultError("filename_nonce is required when updating encrypted_filename")
        file_rec.encrypted_filename = payload.encrypted_filename
        file_rec.filename_nonce = payload.filename_nonce

    if payload.encrypted_metadata is not None:
        if payload.metadata_nonce is None:
            raise ZeroVaultError("metadata_nonce is required when updating encrypted_metadata")
        file_rec.encrypted_metadata = payload.encrypted_metadata
        file_rec.metadata_nonce = payload.metadata_nonce

    if payload.clear_folder:
        file_rec.folder_id = None
    elif payload.folder_id is not None:
        folder = await db.get(Folder, payload.folder_id)
        if folder is None or folder.owner_id != current_user.id:
            raise NotFoundError("Target folder not found")
        file_rec.folder_id = folder.id

    await append_audit_log(
        db,
        action="FILE_UPDATED",
        user_id=current_user.id,
        file_id=file_rec.id,
        metadata={"folder_changed": payload.clear_folder or payload.folder_id is not None},
    )
    await db.commit()
    await db.refresh(file_rec)
    serialized = await _serialize_file_list(db, current_user.id, [file_rec])
    return serialized[0]


@router.delete("/{file_id}", status_code=status.HTTP_200_OK)
async def move_to_trash(
    file_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Soft-delete a file into Trash (owner only)."""
    file_rec = await db.get(FileRecord, file_id)
    if file_rec is None or file_rec.upload_status != "completed":
        raise NotFoundError("File not found")
    if file_rec.owner_id != current_user.id:
        raise AuthorizationError("Only the file owner can delete this file")
    if file_rec.deleted_at is not None:
        return {"success": True, "message": "File is already in Trash"}

    file_rec.deleted_at = utc_now()
    await append_audit_log(
        db,
        action="FILE_TRASHED",
        user_id=current_user.id,
        file_id=file_rec.id,
        metadata={"object_key": file_rec.object_key},
    )
    await db.commit()
    return {"success": True, "message": "File moved to Trash"}


@router.post("/{file_id}/restore", response_model=FileResponse)
async def restore_from_trash(
    file_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> FileResponse:
    """Restore a soft-deleted file from Trash (owner only)."""
    file_rec = await db.get(FileRecord, file_id)
    if file_rec is None or file_rec.upload_status != "completed":
        raise NotFoundError("File not found")
    if file_rec.owner_id != current_user.id:
        raise AuthorizationError("Only the file owner can restore this file")

    file_rec.deleted_at = None
    await append_audit_log(
        db,
        action="FILE_RESTORED",
        user_id=current_user.id,
        file_id=file_rec.id,
        metadata={},
    )
    await db.commit()
    await db.refresh(file_rec)
    serialized = await _serialize_file_list(db, current_user.id, [file_rec])
    return serialized[0]


@router.delete("/{file_id}/permanent", status_code=status.HTTP_200_OK)
async def permanent_delete_file(
    file_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Permanently delete a file from object storage and PostgreSQL (owner only)."""
    file_rec = await db.get(FileRecord, file_id)
    if file_rec is None:
        raise NotFoundError("File not found")
    if file_rec.owner_id != current_user.id:
        raise AuthorizationError("Only the file owner can permanently delete this file")

    storage = get_storage_service()
    storage.delete_object(file_rec.object_key)

    freed_size = file_rec.encrypted_file_size if file_rec.upload_status == "completed" else 0
    object_key = file_rec.object_key

    await append_audit_log(
        db,
        action="FILE_PERMANENTLY_DELETED",
        user_id=current_user.id,
        file_id=None,
        metadata={"deleted_file_id": str(file_rec.id), "object_key": object_key, "freed_bytes": freed_size},
    )

    await db.delete(file_rec)

    if freed_size > 0:
        quota = (
            await db.execute(select(StorageQuota).where(StorageQuota.user_id == current_user.id))
        ).scalar_one_or_none()
        if quota is not None:
            quota.used_bytes = max(0, quota.used_bytes - freed_size)

    await db.commit()
    return {"success": True, "message": "File permanently deleted"}


@router.post("/trash/empty", status_code=status.HTTP_200_OK)
async def empty_trash(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Permanently delete all trashed files owned by the authenticated user."""
    trashed = list(
        (
            await db.execute(
                select(FileRecord).where(
                    FileRecord.owner_id == current_user.id,
                    FileRecord.deleted_at.is_not(None),
                )
            )
        )
        .scalars()
        .all()
    )
    if not trashed:
        return {"success": True, "deleted_count": 0, "freed_bytes": 0}

    storage = get_storage_service()
    freed_total = 0
    for file_rec in trashed:
        storage.delete_object(file_rec.object_key)
        if file_rec.upload_status == "completed":
            freed_total += file_rec.encrypted_file_size
        await db.delete(file_rec)

    quota = (
        await db.execute(select(StorageQuota).where(StorageQuota.user_id == current_user.id))
    ).scalar_one_or_none()
    if quota is not None:
        quota.used_bytes = max(0, quota.used_bytes - freed_total)

    await append_audit_log(
        db,
        action="TRASH_EMPTIED",
        user_id=current_user.id,
        metadata={"deleted_count": len(trashed), "freed_bytes": freed_total},
    )
    await db.commit()
    return {"success": True, "deleted_count": len(trashed), "freed_bytes": freed_total}


@router.post("/{file_id}/favorite", status_code=status.HTTP_200_OK)
async def add_favorite(
    file_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Bookmark an accessible file as a favorite."""
    await _get_user_access_for_file(db, file_id, current_user.id)
    existing = (
        await db.execute(
            select(Favorite).where(Favorite.user_id == current_user.id, Favorite.file_id == file_id)
        )
    ).scalar_one_or_none()
    if existing is None:
        db.add(Favorite(user_id=current_user.id, file_id=file_id))
        await db.commit()
    return {"success": True, "is_favorite": True}


@router.delete("/{file_id}/favorite", status_code=status.HTTP_200_OK)
async def remove_favorite(
    file_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Remove a file from favorites."""
    existing = (
        await db.execute(
            select(Favorite).where(Favorite.user_id == current_user.id, Favorite.file_id == file_id)
        )
    ).scalar_one_or_none()
    if existing is not None:
        await db.delete(existing)
        await db.commit()
    return {"success": True, "is_favorite": False}
