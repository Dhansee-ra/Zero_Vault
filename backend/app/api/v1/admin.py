"""Role-restricted administrator monitoring endpoints (zero-knowledge compliant)."""

from datetime import timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.base import utc_now
from app.database.session import get_db
from app.dependencies.auth import get_current_admin
from app.models.audit import AuditLog
from app.models.storage import FileAccess, FileRecord, StorageQuota
from app.models.user import User, UserKey
from app.schemas.files import AdminOverviewResponse
from app.services.audit_service import verify_audit_chain

router = APIRouter(prefix="/admin", tags=["Administration"])


@router.get("/overview", response_model=AdminOverviewResponse)
async def admin_overview(
    _: User = Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
) -> AdminOverviewResponse:
    """Return platform-wide metrics without exposing any plaintext file names or keys."""
    now = utc_now()
    day_ago = now - timedelta(hours=24)

    total_users = int((await db.scalar(select(func.count(User.id)))) or 0)
    active_users = int((await db.scalar(select(func.count(User.id)).where(User.is_active.is_(True)))) or 0)

    total_files = int(
        (await db.scalar(select(func.count(FileRecord.id)).where(FileRecord.upload_status == "completed"))) or 0
    )
    active_files = int(
        (
            await db.scalar(
                select(func.count(FileRecord.id)).where(
                    FileRecord.upload_status == "completed", FileRecord.deleted_at.is_(None)
                )
            )
        )
        or 0
    )
    trashed_files = total_files - active_files

    total_storage = int((await db.scalar(select(func.coalesce(func.sum(StorageQuota.used_bytes), 0)))) or 0)
    total_quota = int((await db.scalar(select(func.coalesce(func.sum(StorageQuota.quota_bytes), 0)))) or 0)

    failed_auth_24h = int(
        (
            await db.scalar(
                select(func.count(AuditLog.id)).where(
                    AuditLog.action == "AUTH_LOGIN_FAILED", AuditLog.timestamp >= day_ago
                )
            )
        )
        or 0
    )
    uploads_24h = int(
        (
            await db.scalar(
                select(func.count(AuditLog.id)).where(
                    AuditLog.action == "FILE_UPLOADED", AuditLog.timestamp >= day_ago
                )
            )
        )
        or 0
    )
    shares_active = int(
        (
            await db.scalar(
                select(func.count(FileAccess.id)).where(
                    FileAccess.permission != "owner",
                    FileAccess.revoked_at.is_(None),
                    or_(FileAccess.expires_at.is_(None), FileAccess.expires_at > now),
                )
            )
        )
        or 0
    )

    audit_integrity = await verify_audit_chain(db)

    return AdminOverviewResponse(
        total_users=total_users,
        active_users=active_users,
        total_encrypted_files=total_files,
        active_files=active_files,
        trashed_files=trashed_files,
        total_storage_bytes=total_storage,
        total_quota_bytes=total_quota,
        failed_auth_attempts_24h=failed_auth_24h,
        uploads_24h=uploads_24h,
        shares_active_count=shares_active,
        audit_integrity=audit_integrity,
        zero_knowledge_guarantee=(
            "Administrators can inspect object keys, ciphertext sizes, key fingerprints, "
            "and audit logs, but CANNOT decrypt files or recover plaintext AES/RSA private keys."
        ),
    )


@router.get("/users")
async def admin_list_users(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    _: User = Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """List users, key fingerprints, and storage consumption (admin only)."""
    rows = (
        await db.execute(
            select(User, StorageQuota)
            .outerjoin(StorageQuota, StorageQuota.user_id == User.id)
            .order_by(User.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    ).all()
    items = []
    for user, quota in rows:
        key_fp = (
            await db.execute(
                select(UserKey.public_key_fingerprint)
                .where(UserKey.user_id == user.id, UserKey.is_active.is_(True))
                .order_by(UserKey.key_version.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        items.append(
            {
                "id": str(user.id),
                "username": user.username,
                "email": user.email,
                "role": user.role,
                "is_active": user.is_active,
                "public_key_fingerprint": key_fp,
                "used_bytes": quota.used_bytes if quota else 0,
                "quota_bytes": quota.quota_bytes if quota else 0,
                "created_at": user.created_at.isoformat(),
            }
        )
    total = int((await db.scalar(select(func.count(User.id)))) or 0)
    return {"items": items, "total": total, "page": page, "page_size": page_size}


@router.get("/files")
async def admin_inspect_encrypted_records(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    _: User = Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Zero-knowledge demonstration view: shows raw ciphertext metadata stored server-side.

    Proves that server/admin access only reveals encrypted base64 blobs and
    opaque object keys, never plaintext filenames or file contents.
    """
    rows = (
        await db.execute(
            select(FileRecord, User.email)
            .join(User, User.id == FileRecord.owner_id)
            .where(FileRecord.upload_status == "completed")
            .order_by(FileRecord.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    ).all()
    items = [
        {
            "file_id": str(f.id),
            "owner_email": owner_email,
            "object_key": f.object_key,
            "encrypted_filename_ciphertext": f.encrypted_filename[:48] + "...",
            "encryption_version": f.encryption_version,
            "encryption_nonce": f.encryption_nonce,
            "encrypted_file_size": f.encrypted_file_size,
            "deleted_at": f.deleted_at.isoformat() if f.deleted_at else None,
            "created_at": f.created_at.isoformat(),
        }
        for f, owner_email in rows
    ]
    total = int(
        (await db.scalar(select(func.count(FileRecord.id)).where(FileRecord.upload_status == "completed")))
        or 0
    )
    return {"items": items, "total": total, "page": page, "page_size": page_size}
