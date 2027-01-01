"""FastAPI authentication, authorization, and CSRF dependencies."""

import uuid

import jwt
from fastapi import Depends, Header, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.exceptions import AuthenticationError, AuthorizationError
from app.core.security import constant_time_compare, decode_access_token
from app.database.session import get_db
from app.models.user import User

bearer_scheme = HTTPBearer(auto_error=False)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> User:
    """Authenticate request via short-lived Bearer JWT and return active User."""
    if credentials is None or not credentials.credentials:
        raise AuthenticationError("Missing authentication token")

    try:
        payload = decode_access_token(credentials.credentials)
        user_id = uuid.UUID(str(payload["sub"]))
    except (jwt.PyJWTError, ValueError, KeyError) as exc:
        raise AuthenticationError("Invalid or expired access token") from exc

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if user is None or not user.is_active:
        raise AuthenticationError("User account is inactive or does not exist")
    return user


async def get_current_admin(current_user: User = Depends(get_current_user)) -> User:
    """Require administrator role."""
    if current_user.role != "admin":
        raise AuthorizationError("Administrator privileges required")
    return current_user


def verify_csrf_double_submit(
    request: Request,
    x_csrf_token: str | None = Header(default=None, alias="X-CSRF-Token"),
) -> None:
    """Validate double-submit CSRF token on cookie-authenticated endpoints."""
    settings = get_settings()
    csrf_cookie = request.cookies.get(settings.csrf_cookie_name)
    refresh_cookie = request.cookies.get(settings.refresh_cookie_name)

    if refresh_cookie is None:
        raise AuthenticationError("Missing refresh session cookie")

    if not csrf_cookie or not x_csrf_token or not constant_time_compare(csrf_cookie, x_csrf_token):
        raise AuthorizationError("Invalid or missing CSRF token")
