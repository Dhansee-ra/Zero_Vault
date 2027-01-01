"""Encrypted folder CRUD endpoints."""

import uuid

from fastapi import APIRouter, Depends, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AuthorizationError, ConflictError, NotFoundError
from app.database.session import get_db
from app.dependencies.auth import get_current_user
from app.models.storage import Folder
from app.models.user import User
from app.schemas.files import FolderCreateRequest, FolderResponse, FolderUpdateRequest
from app.services.audit_service import append_audit_log

router = APIRouter(prefix="/folders", tags=["Folders"])


@router.post("", response_model=FolderResponse, status_code=status.HTTP_201_CREATED)
async def create_folder(
    payload: FolderCreateRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> FolderResponse:
    """Create a client-encrypted folder."""
    if payload.parent_id is not None:
        parent = await db.get(Folder, payload.parent_id)
        if parent is None or parent.owner_id != current_user.id:
            raise NotFoundError("Parent folder not found")

    folder = Folder(
        owner_id=current_user.id,
        parent_id=payload.parent_id,
        encrypted_name=payload.encrypted_name,
        name_nonce=payload.name_nonce,
        encrypted_key=payload.encrypted_key,
        key_version=payload.key_version,
    )
    db.add(folder)
    await db.flush()
    await append_audit_log(
        db,
        action="FOLDER_CREATED",
        user_id=current_user.id,
        metadata={"folder_id": str(folder.id)},
    )
    await db.commit()
    await db.refresh(folder)
    return FolderResponse.model_validate(folder)


@router.get("", response_model=list[FolderResponse])
async def list_folders(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[FolderResponse]:
    """List all encrypted folders owned by the authenticated user."""
    rows = (
        await db.execute(
            select(Folder).where(Folder.owner_id == current_user.id).order_by(Folder.created_at.asc())
        )
    ).scalars().all()
    return [FolderResponse.model_validate(r) for r in rows]


@router.patch("/{folder_id}", response_model=FolderResponse)
async def update_folder(
    folder_id: uuid.UUID,
    payload: FolderUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> FolderResponse:
    """Update encrypted folder name or parent folder (owner only)."""
    folder = await db.get(Folder, folder_id)
    if folder is None:
        raise NotFoundError("Folder not found")
    if folder.owner_id != current_user.id:
        raise AuthorizationError("Only the folder owner can modify this folder")

    if payload.encrypted_name is not None:
        if payload.name_nonce is None:
            raise ConflictError("name_nonce is required when updating encrypted_name")
        folder.encrypted_name = payload.encrypted_name
        folder.name_nonce = payload.name_nonce

    if payload.clear_parent:
        folder.parent_id = None
    elif payload.parent_id is not None:
        if payload.parent_id == folder.id:
            raise ConflictError("A folder cannot be its own parent")
        parent = await db.get(Folder, payload.parent_id)
        if parent is None or parent.owner_id != current_user.id:
            raise NotFoundError("Parent folder not found")
        folder.parent_id = parent.id

    await db.commit()
    await db.refresh(folder)
    return FolderResponse.model_validate(folder)


@router.delete("/{folder_id}", status_code=status.HTTP_200_OK)
async def delete_folder(
    folder_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Delete a folder (files inside have folder_id set to NULL)."""
    folder = await db.get(Folder, folder_id)
    if folder is None:
        raise NotFoundError("Folder not found")
    if folder.owner_id != current_user.id:
        raise AuthorizationError("Only the folder owner can delete this folder")

    await db.delete(folder)
    await append_audit_log(
        db,
        action="FOLDER_DELETED",
        user_id=current_user.id,
        metadata={"folder_id": str(folder_id)},
    )
    await db.commit()
    return {"success": True, "message": "Folder deleted"}
