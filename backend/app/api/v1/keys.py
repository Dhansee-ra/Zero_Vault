"""Public key lookup and encrypted private-key backup endpoints."""

import uuid

from fastapi import APIRouter, Depends, status
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError, NotFoundError
from app.core.security import compute_public_key_fingerprint
from app.database.session import get_db
from app.dependencies.auth import get_current_user
from app.models.user import RecoveryKey, User, UserKey
from app.schemas.auth import (
    KeyBackupResponse,
    KeyBackupUpdateRequest,
    PublicKeyResponse,
    RecoveryKeyCreate,
)
from app.services.audit_service import append_audit_log

router = APIRouter(tags=["Key Management"])


@router.get("/users/lookup/public-key", response_model=PublicKeyResponse)
async def lookup_public_key_by_email(
    email: str,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> PublicKeyResponse:
    """Look up a recipient's active RSA public key and fingerprint by email address."""
    normalized = email.strip().lower()
    stmt = (
        select(User, UserKey)
        .join(UserKey, UserKey.user_id == User.id)
        .where(User.email == normalized, User.is_active.is_(True), UserKey.is_active.is_(True))
        .order_by(UserKey.key_version.desc())
        .limit(1)
    )
    row = (await db.execute(stmt)).first()
    if row is None:
        raise NotFoundError("No registered user with an initialized vault was found for that email")
    user, key = row
    return PublicKeyResponse(
        user_id=user.id,
        username=user.username,
        email=user.email,
        public_key=key.public_key,
        public_key_fingerprint=key.public_key_fingerprint,
        key_version=key.key_version,
        created_at=key.created_at,
    )


@router.get("/users/{user_id}/public-key", response_model=PublicKeyResponse)
async def get_user_public_key_by_id(
    user_id: uuid.UUID,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> PublicKeyResponse:
    """Retrieve a registered user's active RSA public key and SHA-256 fingerprint."""
    stmt = (
        select(User, UserKey)
        .join(UserKey, UserKey.user_id == User.id)
        .where(User.id == user_id, User.is_active.is_(True), UserKey.is_active.is_(True))
        .order_by(UserKey.key_version.desc())
        .limit(1)
    )
    row = (await db.execute(stmt)).first()
    if row is None:
        raise NotFoundError("Active public key not found for user")
    user, key = row
    return PublicKeyResponse(
        user_id=user.id,
        username=user.username,
        email=user.email,
        public_key=key.public_key,
        public_key_fingerprint=key.public_key_fingerprint,
        key_version=key.key_version,
        created_at=key.created_at,
    )


@router.get("/keys/backup", response_model=KeyBackupResponse)
async def get_key_backup(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> KeyBackupResponse:
    """Retrieve authenticated user's encrypted private-key backup and Argon2id parameters."""
    key_result = await db.execute(
        select(UserKey)
        .where(UserKey.user_id == current_user.id, UserKey.is_active.is_(True))
        .order_by(UserKey.key_version.desc())
        .limit(1)
    )
    user_key = key_result.scalar_one_or_none()
    if user_key is None:
        raise NotFoundError("Vault keys have not been initialized for this account")

    rec_result = await db.execute(
        select(RecoveryKey).where(RecoveryKey.user_id == current_user.id)
    )
    rec = rec_result.scalar_one_or_none()
    rec_schema = (
        RecoveryKeyCreate(
            encrypted_private_key=rec.encrypted_private_key,
            recovery_salt=rec.recovery_salt,
            recovery_nonce=rec.recovery_nonce,
            key_derivation_parameters=rec.key_derivation_parameters,
            key_version=rec.key_version,
        )
        if rec is not None
        else None
    )

    return KeyBackupResponse(
        user_id=current_user.id,
        public_key=user_key.public_key,
        public_key_fingerprint=user_key.public_key_fingerprint,
        encrypted_private_key=user_key.encrypted_private_key,
        key_derivation_salt=user_key.key_derivation_salt,
        key_derivation_parameters=user_key.key_derivation_parameters,
        private_key_encryption_nonce=user_key.private_key_encryption_nonce,
        key_version=user_key.key_version,
        created_at=user_key.created_at,
        recovery=rec_schema,
    )


@router.put("/keys/backup", response_model=KeyBackupResponse, status_code=status.HTTP_200_OK)
async def put_key_backup(
    payload: KeyBackupUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> KeyBackupResponse:
    """Create or update the user's client-encrypted private key backup (and optional recovery key)."""
    computed_fp = compute_public_key_fingerprint(payload.public_key)
    if (
        payload.public_key_fingerprint
        and payload.public_key_fingerprint.lower() != computed_fp.lower()
    ):
        raise ConflictError("Provided public key fingerprint does not match SPKI key bytes")

    existing_active = (
        await db.execute(
            select(UserKey)
            .where(UserKey.user_id == current_user.id, UserKey.is_active.is_(True))
            .order_by(UserKey.key_version.desc())
            .limit(1)
        )
    ).scalar_one_or_none()

    existing_same_version = (
        await db.execute(
            select(UserKey).where(
                UserKey.user_id == current_user.id, UserKey.key_version == payload.key_version
            )
        )
    ).scalar_one_or_none()

    public_key_changed = (
        existing_active is not None and existing_active.public_key_fingerprint != computed_fp
    )

    if existing_same_version is not None:
        # Re-wrapping the same key version (e.g., vault passphrase rotation)
        if existing_same_version.public_key_fingerprint != computed_fp:
            raise ConflictError("Cannot replace public key without incrementing key_version")
        existing_same_version.encrypted_private_key = payload.encrypted_private_key
        existing_same_version.key_derivation_salt = payload.key_derivation_salt
        existing_same_version.key_derivation_parameters = payload.key_derivation_parameters
        existing_same_version.private_key_encryption_nonce = payload.private_key_encryption_nonce
        saved_key = existing_same_version
    else:
        await db.execute(
            update(UserKey)
            .where(UserKey.user_id == current_user.id, UserKey.is_active.is_(True))
            .values(is_active=False)
        )
        saved_key = UserKey(
            user_id=current_user.id,
            public_key=payload.public_key,
            public_key_fingerprint=computed_fp,
            encrypted_private_key=payload.encrypted_private_key,
            key_derivation_salt=payload.key_derivation_salt,
            key_derivation_parameters=payload.key_derivation_parameters,
            private_key_encryption_nonce=payload.private_key_encryption_nonce,
            key_version=payload.key_version,
            is_active=True,
        )
        db.add(saved_key)

    if payload.recovery is not None:
        existing_rec = (
            await db.execute(select(RecoveryKey).where(RecoveryKey.user_id == current_user.id))
        ).scalar_one_or_none()
        if existing_rec is not None:
            existing_rec.encrypted_private_key = payload.recovery.encrypted_private_key
            existing_rec.recovery_salt = payload.recovery.recovery_salt
            existing_rec.recovery_nonce = payload.recovery.recovery_nonce
            existing_rec.key_derivation_parameters = payload.recovery.key_derivation_parameters
            existing_rec.key_version = payload.recovery.key_version
        else:
            db.add(
                RecoveryKey(
                    user_id=current_user.id,
                    encrypted_private_key=payload.recovery.encrypted_private_key,
                    recovery_salt=payload.recovery.recovery_salt,
                    recovery_nonce=payload.recovery.recovery_nonce,
                    key_derivation_parameters=payload.recovery.key_derivation_parameters,
                    key_version=payload.recovery.key_version,
                )
            )

    action = "PUBLIC_KEY_CHANGED" if public_key_changed else "VAULT_BACKUP_UPDATED"
    await append_audit_log(
        db,
        action=action,
        user_id=current_user.id,
        metadata={
            "key_version": payload.key_version,
            "public_key_fingerprint": computed_fp,
            "has_recovery": payload.recovery is not None,
        },
    )
    await db.commit()
    await db.refresh(saved_key)

    rec_after = (
        await db.execute(select(RecoveryKey).where(RecoveryKey.user_id == current_user.id))
    ).scalar_one_or_none()
    return KeyBackupResponse(
        user_id=current_user.id,
        public_key=saved_key.public_key,
        public_key_fingerprint=saved_key.public_key_fingerprint,
        encrypted_private_key=saved_key.encrypted_private_key,
        key_derivation_salt=saved_key.key_derivation_salt,
        key_derivation_parameters=saved_key.key_derivation_parameters,
        private_key_encryption_nonce=saved_key.private_key_encryption_nonce,
        key_version=saved_key.key_version,
        created_at=saved_key.created_at,
        recovery=(
            RecoveryKeyCreate(
                encrypted_private_key=rec_after.encrypted_private_key,
                recovery_salt=rec_after.recovery_salt,
                recovery_nonce=rec_after.recovery_nonce,
                key_derivation_parameters=rec_after.key_derivation_parameters,
                key_version=rec_after.key_version,
            )
            if rec_after is not None
            else None
        ),
    )
