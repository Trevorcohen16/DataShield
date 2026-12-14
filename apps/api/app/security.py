from __future__ import annotations

import hashlib
import hmac
import os
import threading
import time
from collections import defaultdict, deque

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
    """Per-process sliding-window limiter; use a shared store in production."""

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


rate_limiter = InMemoryRateLimiter(
    limit=int(os.getenv("DATASHIELD_RATE_LIMIT", "60")),
    window_seconds=int(os.getenv("DATASHIELD_RATE_WINDOW_SECONDS", "60")),
)


def enforce_rate_limit(request: Request, identity: str | None = None) -> None:
    """Limit authenticated keys separately; use client IP in local legacy mode."""
    client_host = request.client.host if request.client else "unknown"
    rate_limit_key = f"key:{identity}" if identity else f"ip:{client_host}"
    if not rate_limiter.check(rate_limit_key):
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Try again later.",
            headers={"Retry-After": str(rate_limiter.window_seconds)},
        )
