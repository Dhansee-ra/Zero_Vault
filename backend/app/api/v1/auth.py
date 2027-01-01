"""Authentication, session refresh rotation, logout, profile, and password change endpoints."""

import asyncio
import uuid
from datetime import UTC, timedelta

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.exceptions import AuthenticationError, ConflictError
from app.core.security import (
    compute_public_key_fingerprint,
    create_access_token,
    generate_csrf_token,
    generate_refresh_token,
    hash_password,
    hash_token,
    password_needs_rehash,
    verify_password,
)
from app.database.base import utc_now
from app.database.session import get_db
from app.dependencies.auth import get_current_user, verify_csrf_double_submit
from app.middleware.rate_limit import auth_rate_limit, get_client_ip
from app.models.storage import StorageQuota
from app.models.user import RecoveryKey, RefreshSession, User, UserKey
from app.schemas.auth import (
    AuthTokenResponse,
    ChangePasswordRequest,
    LoginRequest,
    ProfileUpdateRequest,
    RegisterRequest,
    UserResponse,
)
from app.services.audit_service import append_audit_log

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _set_auth_cookies(response: Response, refresh_token: str, csrf_token: str) -> None:
    settings = get_settings()
    max_age = settings.refresh_token_expire_days * 24 * 60 * 60
    cookie_kwargs = {
        "max_age": max_age,
        "path": "/",
        "secure": settings.cookie_secure,
        "samesite": settings.cookie_samesite,
    }
    if settings.cookie_domain:
        cookie_kwargs["domain"] = settings.cookie_domain

    response.set_cookie(
        key=settings.refresh_cookie_name,
        value=refresh_token,
        httponly=True,
        **cookie_kwargs,
    )
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=csrf_token,
        httponly=False,
        **cookie_kwargs,
    )


def _clear_auth_cookies(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(key=settings.refresh_cookie_name, path="/")
    response.delete_cookie(key=settings.csrf_cookie_name, path="/")


async def _build_user_response(db: AsyncSession, user: User) -> UserResponse:
    key_count = await db.scalar(
        select(func.count(UserKey.id)).where(UserKey.user_id == user.id, UserKey.is_active.is_(True))
    )
    rec_count = await db.scalar(
        select(func.count(RecoveryKey.id)).where(RecoveryKey.user_id == user.id)
    )
    return UserResponse(
        id=user.id,
        username=user.username,
        email=user.email,
        role=user.role,
        is_active=user.is_active,
        has_vault_keys=bool(key_count and key_count > 0),
        has_recovery_key=bool(rec_count and rec_count > 0),
        created_at=user.created_at,
        updated_at=user.updated_at,
    )


@router.post(
    "/register",
    response_model=AuthTokenResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(auth_rate_limit)],
)
async def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> AuthTokenResponse:
    """Register a new ZeroVault user and optionally store client-generated vault keys."""
    settings = get_settings()

    existing = await db.execute(
        select(User).where((User.email == payload.email) | (User.username == payload.username))
    )
    if existing.scalar_one_or_none() is not None:
        raise ConflictError("An account with this email or username already exists")

    password_hash = await asyncio.to_thread(hash_password, payload.password)
    user = User(
        username=payload.username,
        email=payload.email,
        password_hash=password_hash,
        role="user",
        is_active=True,
    )
    db.add(user)
    await db.flush()

    quota = StorageQuota(
        user_id=user.id,
        quota_bytes=settings.default_user_quota_bytes,
        used_bytes=0,
        reserved_bytes=0,
    )
    db.add(quota)

    if payload.keys is not None:
        computed_fp = compute_public_key_fingerprint(payload.keys.public_key)
        if (
            payload.keys.public_key_fingerprint
            and payload.keys.public_key_fingerprint.lower() != computed_fp.lower()
        ):
            raise ConflictError("Public key fingerprint mismatch")

        user_key = UserKey(
            user_id=user.id,
            public_key=payload.keys.public_key,
            public_key_fingerprint=computed_fp,
            encrypted_private_key=payload.keys.encrypted_private_key,
            key_derivation_salt=payload.keys.key_derivation_salt,
            key_derivation_parameters=payload.keys.key_derivation_parameters,
            private_key_encryption_nonce=payload.keys.private_key_encryption_nonce,
            key_version=payload.keys.key_version,
            is_active=True,
        )
        db.add(user_key)

    if payload.recovery is not None:
        rec_key = RecoveryKey(
            user_id=user.id,
            encrypted_private_key=payload.recovery.encrypted_private_key,
            recovery_salt=payload.recovery.recovery_salt,
            recovery_nonce=payload.recovery.recovery_nonce,
            key_derivation_parameters=payload.recovery.key_derivation_parameters,
            key_version=payload.recovery.key_version,
        )
        db.add(rec_key)

    raw_refresh = generate_refresh_token()
    csrf_token = generate_csrf_token()
    refresh_session = RefreshSession(
        user_id=user.id,
        token_hash=hash_token(raw_refresh),
        family_id=uuid.uuid4(),
        expires_at=utc_now() + timedelta(days=settings.refresh_token_expire_days),
        user_agent=(request.headers.get("user-agent") or "")[:256],
        ip_address=get_client_ip(request),
    )
    db.add(refresh_session)

    await append_audit_log(
        db,
        action="USER_REGISTERED",
        user_id=user.id,
        metadata={
            "has_initial_keys": payload.keys is not None,
            "has_recovery_key": payload.recovery is not None,
            "ip_address": get_client_ip(request),
        },
    )
    await db.commit()
    await db.refresh(user)

    _set_auth_cookies(response, raw_refresh, csrf_token)
    access_token = create_access_token(str(user.id), user.role, user.email)
    user_resp = await _build_user_response(db, user)

    return AuthTokenResponse(
        access_token=access_token,
        expires_in=settings.access_token_expire_minutes * 60,
        user=user_resp,
    )


@router.post(
    "/login",
    response_model=AuthTokenResponse,
    dependencies=[Depends(auth_rate_limit)],
)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> AuthTokenResponse:
    """Authenticate user with Argon2id password verification and issue JWT + refresh cookie."""
    settings = get_settings()
    result = await db.execute(select(User).where(User.email == payload.email))
    user = result.scalar_one_or_none()

    password_ok = (
        await asyncio.to_thread(verify_password, payload.password, user.password_hash)
        if user is not None
        else False
    )
    if user is None or not password_ok:
        await append_audit_log(
            db,
            action="AUTH_LOGIN_FAILED",
            user_id=user.id if user else None,
            metadata={
                "email": payload.email,
                "ip_address": get_client_ip(request),
            },
        )
        await db.commit()
        raise AuthenticationError("Invalid email or password")

    if not user.is_active:
        raise AuthenticationError("User account is disabled")

    if password_needs_rehash(user.password_hash):
        user.password_hash = await asyncio.to_thread(hash_password, payload.password)

    raw_refresh = generate_refresh_token()
    csrf_token = generate_csrf_token()
    session = RefreshSession(
        user_id=user.id,
        token_hash=hash_token(raw_refresh),
        family_id=uuid.uuid4(),
        expires_at=utc_now() + timedelta(days=settings.refresh_token_expire_days),
        user_agent=(request.headers.get("user-agent") or "")[:256],
        ip_address=get_client_ip(request),
    )
    db.add(session)

    await append_audit_log(
        db,
        action="USER_LOGIN",
        user_id=user.id,
        metadata={"ip_address": get_client_ip(request)},
    )
    await db.commit()
    await db.refresh(user)

    _set_auth_cookies(response, raw_refresh, csrf_token)
    access_token = create_access_token(str(user.id), user.role, user.email)
    user_resp = await _build_user_response(db, user)

    return AuthTokenResponse(
        access_token=access_token,
        expires_in=settings.access_token_expire_minutes * 60,
        user=user_resp,
    )


@router.post(
    "/refresh",
    response_model=AuthTokenResponse,
    dependencies=[Depends(auth_rate_limit), Depends(verify_csrf_double_submit)],
)
async def refresh_session_token(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> AuthTokenResponse:
    """Rotate refresh token using HttpOnly cookie and detect token reuse attacks."""
    settings = get_settings()
    raw_refresh = request.cookies.get(settings.refresh_cookie_name)
    if not raw_refresh:
        raise AuthenticationError("Missing refresh token")

    token_digest = hash_token(raw_refresh)
    result = await db.execute(
        select(RefreshSession).where(RefreshSession.token_hash == token_digest)
    )
    session = result.scalar_one_or_none()
    if session is None:
        raise AuthenticationError("Invalid refresh session")

    now = utc_now()
    expires_at = (
        session.expires_at.replace(tzinfo=UTC)
        if session.expires_at.tzinfo is None
        else session.expires_at
    )

    # Reuse detection: if a previously rotated/revoked token is replayed, revoke entire family
    if session.revoked_at is not None:
        await db.execute(
            update(RefreshSession)
            .where(RefreshSession.family_id == session.family_id, RefreshSession.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        await append_audit_log(
            db,
            action="REFRESH_TOKEN_REUSE_DETECTED",
            user_id=session.user_id,
            metadata={"family_id": str(session.family_id)},
        )
        await db.commit()
        _clear_auth_cookies(response)
        raise AuthenticationError("Refresh token reuse detected; session family revoked")

    if expires_at <= now:
        session.revoked_at = now
        await db.commit()
        _clear_auth_cookies(response)
        raise AuthenticationError("Refresh session expired")

    user_result = await db.execute(select(User).where(User.id == session.user_id))
    user = user_result.scalar_one_or_none()
    if user is None or not user.is_active:
        raise AuthenticationError("User account is inactive")

    # Rotate: revoke old token and issue new token in same family
    session.revoked_at = now
    new_raw_refresh = generate_refresh_token()
    new_csrf = generate_csrf_token()
    new_session = RefreshSession(
        user_id=user.id,
        token_hash=hash_token(new_raw_refresh),
        family_id=session.family_id,
        expires_at=now + timedelta(days=settings.refresh_token_expire_days),
        user_agent=(request.headers.get("user-agent") or "")[:256],
        ip_address=get_client_ip(request),
    )
    db.add(new_session)
    await db.commit()

    _set_auth_cookies(response, new_raw_refresh, new_csrf)
    access_token = create_access_token(str(user.id), user.role, user.email)
    user_resp = await _build_user_response(db, user)

    return AuthTokenResponse(
        access_token=access_token,
        expires_in=settings.access_token_expire_minutes * 60,
        user=user_resp,
    )


@router.post("/logout", status_code=status.HTTP_200_OK)
async def logout(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Revoke active refresh cookie session (with CSRF verification if cookie present)."""
    settings = get_settings()
    raw_refresh = request.cookies.get(settings.refresh_cookie_name)
    if raw_refresh:
        verify_csrf_double_submit(request, request.headers.get("X-CSRF-Token"))
        token_digest = hash_token(raw_refresh)
        result = await db.execute(
            select(RefreshSession).where(RefreshSession.token_hash == token_digest)
        )
        session = result.scalar_one_or_none()
        if session is not None and session.revoked_at is None:
            session.revoked_at = utc_now()
            await append_audit_log(
                db,
                action="USER_LOGOUT",
                user_id=session.user_id,
                metadata={"ip_address": get_client_ip(request)},
            )
            await db.commit()

    _clear_auth_cookies(response)
    return {"success": True, "message": "Logged out successfully"}


@router.get("/me", response_model=UserResponse)
async def get_me(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> UserResponse:
    """Return authenticated user profile and vault initialization status."""
    return await _build_user_response(db, current_user)


@router.patch("/me", response_model=UserResponse)
async def update_profile(
    payload: ProfileUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> UserResponse:
    """Update authenticated user's profile details."""
    if payload.username != current_user.username:
        exists = await db.execute(
            select(User).where(User.username == payload.username, User.id != current_user.id)
        )
        if exists.scalar_one_or_none() is not None:
            raise ConflictError("Username is already taken")
        current_user.username = payload.username
        await append_audit_log(
            db,
            action="USER_PROFILE_UPDATED",
            user_id=current_user.id,
            metadata={"username_updated": True},
        )
        await db.commit()
        await db.refresh(current_user)
    return await _build_user_response(db, current_user)


@router.post("/change-password", status_code=status.HTTP_200_OK)
async def change_password(
    payload: ChangePasswordRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Change account login password without altering the vault passphrase or keys."""
    if not await asyncio.to_thread(verify_password, payload.current_password, current_user.password_hash):
        raise AuthenticationError("Current password is incorrect")

    current_user.password_hash = await asyncio.to_thread(hash_password, payload.new_password)
    now = utc_now()
    await db.execute(
        update(RefreshSession)
        .where(RefreshSession.user_id == current_user.id, RefreshSession.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    await append_audit_log(
        db,
        action="USER_PASSWORD_CHANGED",
        user_id=current_user.id,
        metadata={"sessions_revoked": True},
    )
    await db.commit()
    return {
        "success": True,
        "message": "Login password updated. Note: your vault passphrase remains independent and unchanged.",
    }
