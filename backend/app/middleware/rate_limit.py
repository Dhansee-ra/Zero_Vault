"""Distributed rate limiter supporting Redis (production) and in-memory fallback (local/tests)."""

import asyncio
import time
from collections import defaultdict, deque

import redis.asyncio as aioredis
from fastapi import Request

from app.core.config import get_settings
from app.core.exceptions import RateLimitError
from app.core.logging import get_logger

logger = get_logger(__name__)


class RateLimiterBackend:
    """Rate limiter supporting Redis atomic counters with in-memory sliding window fallback."""

    def __init__(self) -> None:
        self._memory_windows: dict[str, deque[float]] = defaultdict(deque)
        self._lock = asyncio.Lock()
        self._redis: aioredis.Redis | None = None
        self._redis_checked = False

    async def _get_redis(self) -> aioredis.Redis | None:
        settings = get_settings()
        if not settings.redis_url:
            return None
        if self._redis is None and not self._redis_checked:
            self._redis_checked = True
            try:
                client = aioredis.from_url(
                    settings.redis_url,
                    encoding="utf-8",
                    decode_responses=True,
                    socket_connect_timeout=1.0,
                )
                await client.ping()
                self._redis = client
            except Exception as exc:
                logger.warning("redis_unavailable_using_memory_fallback", error=str(exc))
                self._redis = None
        return self._redis

    async def reset(self) -> None:
        """Clear in-memory rate limit buckets and reset Redis client (used in tests)."""
        async with self._lock:
            self._memory_windows.clear()
        if self._redis is not None:
            try:
                await self._redis.aclose()
            except Exception:
                pass
        self._redis = None
        self._redis_checked = False

    async def check_rate_limit(self, key: str, max_requests: int, window_seconds: int) -> None:
        settings = get_settings()
        if not settings.rate_limit_enabled:
            return

        redis_client = await self._get_redis()
        if redis_client is not None:
            try:
                bucket = int(time.time() // window_seconds)
                redis_key = f"zv:rl:{key}:{bucket}"
                count = await redis_client.incr(redis_key)
                if count == 1:
                    await redis_client.expire(redis_key, window_seconds + 1)
                if count > max_requests:
                    raise RateLimitError(
                        f"Rate limit exceeded ({max_requests} requests per {window_seconds}s)."
                    )
                return
            except RateLimitError:
                raise
            except Exception as exc:
                logger.warning("redis_rate_limit_error_fallback", error=str(exc))

        now = time.monotonic()
        cutoff = now - window_seconds
        async with self._lock:
            dq = self._memory_windows[key]
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= max_requests:
                raise RateLimitError(
                    f"Rate limit exceeded ({max_requests} requests per {window_seconds}s)."
                )
            dq.append(now)


rate_limiter = RateLimiterBackend()


def get_client_ip(request: Request) -> str:
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


async def auth_rate_limit(request: Request) -> None:
    """Strict rate limit dependency for authentication endpoints."""
    settings = get_settings()
    ip = get_client_ip(request)
    key = f"auth:{ip}:{request.url.path}"
    await rate_limiter.check_rate_limit(
        key,
        max_requests=settings.auth_rate_limit_requests,
        window_seconds=settings.auth_rate_limit_window_seconds,
    )


async def api_rate_limit(request: Request) -> None:
    """General API rate limit dependency."""
    settings = get_settings()
    ip = get_client_ip(request)
    key = f"api:{ip}"
    await rate_limiter.check_rate_limit(
        key,
        max_requests=settings.api_rate_limit_requests,
        window_seconds=settings.api_rate_limit_window_seconds,
    )
