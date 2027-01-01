"""Storage usage, tamper-evident audit log retrieval, verification, and checkpoint endpoints."""

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.database.base import utc_now
from app.database.session import get_db
from app.dependencies.auth import get_current_admin, get_current_user
from app.models.audit import AuditLog
from app.models.storage import FileAccess, FileRecord, StorageQuota
from app.models.user import User
from app.schemas.files import (
    AuditLogListResponse,
    AuditLogResponse,
    AuditVerifyResponse,
    StorageUsageResponse,
)
from app.services.audit_service import (
    append_audit_log,
    create_audit_checkpoint,
    verify_audit_chain,
)

router = APIRouter(tags=["Monitoring & Audit"])


@router.get("/storage/usage", response_model=StorageUsageResponse)
async def get_storage_usage(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> StorageUsageResponse:
    """Return authenticated user's storage quota, used bytes, and file counts."""
    settings = get_settings()
    quota = (
        await db.execute(select(StorageQuota).where(StorageQuota.user_id == current_user.id))
    ).scalar_one_or_none()
    if quota is None:
        quota_bytes = settings.default_user_quota_bytes
        used_bytes = 0
        reserved_bytes = 0
    else:
        quota_bytes = quota.quota_bytes
        used_bytes = quota.used_bytes
        reserved_bytes = quota.reserved_bytes

    active_file_count = int(
        (
            await db.scalar(
                select(func.count(FileRecord.id)).where(
                    FileRecord.owner_id == current_user.id,
                    FileRecord.upload_status == "completed",
                    FileRecord.deleted_at.is_(None),
                )
            )
        )
        or 0
    )
    trashed_file_count = int(
        (
            await db.scalar(
                select(func.count(FileRecord.id)).where(
                    FileRecord.owner_id == current_user.id,
                    FileRecord.upload_status == "completed",
                    FileRecord.deleted_at.is_not(None),
                )
            )
        )
        or 0
    )

    now = utc_now()
    shared_by_me_count = int(
        (
            await db.scalar(
                select(func.count(FileAccess.id)).where(
                    FileAccess.shared_by == current_user.id,
                    FileAccess.permission != "owner",
                    FileAccess.revoked_at.is_(None),
                    or_(FileAccess.expires_at.is_(None), FileAccess.expires_at > now),
                )
            )
        )
        or 0
    )
    shared_with_me_count = int(
        (
            await db.scalar(
                select(func.count(FileAccess.id))
                .join(FileRecord, FileRecord.id == FileAccess.file_id)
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
            )
        )
        or 0
    )

    return StorageUsageResponse(
        quota_bytes=quota_bytes,
        used_bytes=used_bytes,
        reserved_bytes=reserved_bytes,
        available_bytes=max(0, quota_bytes - used_bytes - reserved_bytes),
        active_file_count=active_file_count,
        trashed_file_count=trashed_file_count,
        shared_by_me_count=shared_by_me_count,
        shared_with_me_count=shared_with_me_count,
    )


@router.get("/audit/logs", response_model=AuditLogListResponse)
async def list_audit_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    action: str | None = Query(default=None),
    scope: str = Query(default="mine", pattern=r"^(mine|all)$"),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> AuditLogListResponse:
    """List audit log records (non-admins see only their own events; admins can view all)."""
    conditions = []
    if scope == "mine" or current_user.role != "admin":
        conditions.append(AuditLog.user_id == current_user.id)
    if action:
        conditions.append(AuditLog.action == action)

    total_stmt = select(func.count(AuditLog.id))
    items_stmt = select(AuditLog)
    if conditions:
        total_stmt = total_stmt.where(and_(*conditions))
        items_stmt = items_stmt.where(and_(*conditions))

    total = int((await db.scalar(total_stmt)) or 0)
    rows = (
        await db.execute(
            items_stmt.order_by(AuditLog.sequence_number.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    ).scalars().all()

    return AuditLogListResponse(
        items=[
            AuditLogResponse(
                id=r.id,
                sequence_number=r.sequence_number,
                user_id=r.user_id,
                file_id=r.file_id,
                action=r.action,
                source=r.source,
                timestamp=r.timestamp,
                previous_hash=r.previous_hash,
                current_hash=r.current_hash,
                metadata=r.event_metadata or {},
            )
            for r in rows
        ],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/audit/verify", response_model=AuditVerifyResponse)
async def verify_audit_log_integrity(
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> AuditVerifyResponse:
    """Verify SHA-256 hash chain integrity and external checkpoint alignment."""
    return await verify_audit_chain(db)


@router.post("/audit/checkpoint", status_code=status.HTTP_201_CREATED)
async def create_checkpoint(
    current_admin: User = Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Anchor current audit chain head to DB checkpoint and external checkpoint file (admin only)."""
    cp = await create_audit_checkpoint(db)
    await append_audit_log(
        db,
        action="ADMIN_AUDIT_CHECKPOINT_CREATED",
        user_id=current_admin.id,
        metadata={
            "anchored_sequence": cp.sequence_number if cp else 0,
            "chain_hash": cp.chain_hash if cp else None,
        },
    )
    await db.commit()
    return {
        "success": True,
        "checkpoint": {
            "sequence_number": cp.sequence_number if cp else 0,
            "chain_hash": cp.chain_hash if cp else None,
            "external_destination": cp.external_destination if cp else None,
        },
    }
