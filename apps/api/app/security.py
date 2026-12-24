from __future__ import annotations

import hashlib
import hmac
import os
import threading
import time
from collections import defaultdict, deque

import redis
from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy.orm import Session

from app.db import get_db
from app.services.api_keys import AuthenticatedAPIKey, authenticate_api_key


def require_api_key(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> None:
    """Validate the temporary environment-configured key used in local mode."""
    del request
    required = os.getenv("DATASHIELD_REQUIRE_AUTH", "false").lower() == "true"
    expected_digest = os.getenv("DATASHIELD_API_KEY_SHA256", "").strip().lower()
    if not required and not expected_digest:
        return
    if not expected_digest:
        raise HTTPException(
            status_code=503,
            detail="API authentication is required but is not configured",
        )
    if not x_api_key:
        raise HTTPException(
            status_code=401,
            detail="A valid API key is required",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    supplied_digest = hashlib.sha256(x_api_key.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(supplied_digest, expected_digest):
        raise HTTPException(
            status_code=401,
            detail="A valid API key is required",
            headers={"WWW-Authenticate": "ApiKey"},
        )


def require_admin_key(
    x_admin_key: str | None = Header(
        default=None,
        alias="X-DataShield-Admin-Key",
    ),
) -> None:
    """Verify the separately configured bootstrap administrator credential."""
    expected_digest = os.getenv("DATASHIELD_ADMIN_API_KEY_SHA256", "").strip().lower()
    if not expected_digest:
        raise HTTPException(
            status_code=503,
            detail="Administrative authentication is not configured",
        )
    if not x_admin_key:
        raise HTTPException(
            status_code=401,
            detail="A valid administrator credential is required",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    supplied_digest = hashlib.sha256(x_admin_key.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(supplied_digest, expected_digest):
        raise HTTPException(
            status_code=401,
            detail="A valid administrator credential is required",
            headers={"WWW-Authenticate": "ApiKey"},
        )


def api_key_auth(required_scope: str):
    """Build a dependency that authenticates DB keys or legacy local credentials."""

    def dependency(
        request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        session: Session = Depends(get_db),
    ) -> AuthenticatedAPIKey | None:
        database_auth_enabled = (
            os.getenv("DATASHIELD_DATABASE_AUTH_ENABLED", "false").lower() == "true"
        )
        if not database_auth_enabled:
            require_api_key(request, x_api_key)
            return None

        authenticated = authenticate_api_key(session, x_api_key)
        if authenticated is None:
            raise HTTPException(
                status_code=401,
                detail="A valid API key is required",
                headers={"WWW-Authenticate": "ApiKey"},
            )
        if required_scope not in authenticated.scopes:
            raise HTTPException(
                status_code=403,
                detail="The API key does not grant the required permission",
            )
        session.commit()
        return authenticated

    return dependency


class InMemoryRateLimiter:
    """Per-process sliding-window limiter for local development and tests."""

    def __init__(self, limit: int = 60, window_seconds: int = 60) -> None:
        if limit < 1 or window_seconds < 1:
            raise ValueError("Rate limit and window must be positive")
        self.limit = limit
        self.window_seconds = window_seconds
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, now: float | None = None) -> bool:
        current = time.monotonic() if now is None else now
        cutoff = current - self.window_seconds
        with self._lock:
            events = self._events[key]
            while events and events[0] <= cutoff:
                events.popleft()
            if len(events) >= self.limit:
                return False
            events.append(current)
            return True


class RedisRateLimiter:
    """Atomic shared sliding-window limiter; identities are hashed before storage."""

    _SCRIPT = """
    local key = KEYS[1]
    local now_ms = tonumber(ARGV[1])
    local window_ms = tonumber(ARGV[2])
    local max_requests = tonumber(ARGV[3])
    local member = ARGV[4]
    redis.call('ZREMRANGEBYSCORE', key, '-inf', now_ms - window_ms)
    local count = redis.call('ZCARD', key)
    if count >= max_requests then
        return 0
    end
    redis.call('ZADD', key, now_ms, member)
    redis.call('PEXPIRE', key, window_ms + 1000)
    return 1
    """

    def __init__(
        self,
        client: redis.Redis,
        limit: int = 60,
        window_seconds: int = 60,
        namespace: str = "datashield:rate-limit:v1",
    ) -> None:
        if limit < 1 or window_seconds < 1:
            raise ValueError("Rate limit and window must be positive")
        self.client = client
        self.limit = limit
        self.window_seconds = window_seconds
        self.namespace = namespace

    def check(self, identity: str) -> bool:
        identity_digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()
        redis_key = f"{self.namespace}:{identity_digest}"
        now_ms = time.time_ns() // 1_000_000
        member = f"{now_ms}:{time.time_ns()}"
        result = self.client.eval(
            self._SCRIPT,
            1,
            redis_key,
            now_ms,
            self.window_seconds * 1000,
            self.limit,
            member,
        )
        return bool(result)


def _build_rate_limiter(*, limit: int, window_seconds: int, namespace: str):
    redis_url = os.getenv("DATASHIELD_REDIS_URL", "").strip()
    if redis_url:
        return RedisRateLimiter(
            redis.Redis.from_url(redis_url, socket_connect_timeout=2, socket_timeout=2),
            limit=limit,
            window_seconds=window_seconds,
            namespace=namespace,
        )
    return InMemoryRateLimiter(limit=limit, window_seconds=window_seconds)


rate_window_seconds = int(os.getenv("DATASHIELD_RATE_WINDOW_SECONDS", "60"))
rate_limiter = _build_rate_limiter(
    limit=int(os.getenv("DATASHIELD_RATE_LIMIT", "60")),
    window_seconds=rate_window_seconds,
    namespace="datashield:rate-limit:key:v1",
)
organization_rate_limiter = _build_rate_limiter(
    limit=int(os.getenv("DATASHIELD_ORG_RATE_LIMIT", "600")),
    window_seconds=int(os.getenv("DATASHIELD_ORG_RATE_WINDOW_SECONDS", str(rate_window_seconds))),
    namespace="datashield:rate-limit:organization:v1",
)
# Administrative dashboard traffic is served by one Render instance today.
# Keep this small control-plane quota process-local so an optional Redis outage
# cannot take organization/key management offline. Revisit with a shared limiter
# before increasing the API service instance count.
admin_rate_limiter = InMemoryRateLimiter(
    limit=int(os.getenv("DATASHIELD_ADMIN_RATE_LIMIT", "300")),
    window_seconds=int(os.getenv("DATASHIELD_ADMIN_RATE_WINDOW_SECONDS", str(rate_window_seconds))),
)


def _check_limiter(limiter, identity: str, *, message: str) -> None:
    try:
        allowed = limiter.check(identity)
    except redis.RedisError as exc:
        if isinstance(limiter, RedisRateLimiter):
            raise HTTPException(
                status_code=503,
                detail="Shared rate limiting is temporarily unavailable",
                headers={"Retry-After": str(limiter.window_seconds)},
            ) from exc
        raise
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=message,
            headers={"Retry-After": str(limiter.window_seconds)},
        )


def enforce_admin_rate_limit(request: Request) -> None:
    """Apply a separate shared quota to authenticated dashboard administration.

    Admin requests use a stable service identity rather than the hosting proxy IP.
    This prevents unrelated tenants and dashboard refreshes from exhausting the
    public API's per-IP quota.
    """
    _check_limiter(
        admin_rate_limiter,
        "bootstrap-admin",
        message="Administrative rate limit exceeded. Try again shortly.",
    )


def enforce_rate_limit(
    request: Request,
    identity: str | None = None,
    organization_id: str | None = None,
) -> None:
    """Enforce per-key/IP and, for tenant keys, organization-wide limits."""
    client_host = request.client.host if request.client else "unknown"
    rate_limit_key = f"key:{identity}" if identity else f"ip:{client_host}"
    _check_limiter(
        rate_limiter,
        rate_limit_key,
        message="Rate limit exceeded. Try again later.",
    )
    if organization_id:
        _check_limiter(
            organization_rate_limiter,
            f"organization:{organization_id}",
            message="Organization rate limit exceeded. Try again later.",
        )
