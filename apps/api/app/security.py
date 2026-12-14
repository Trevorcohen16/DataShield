from __future__ import annotations

import hashlib
import hmac
import os
import threading
import time
from collections import defaultdict, deque

from fastapi import Header, HTTPException, Request


def require_api_key(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> None:
    """Validate an API key against a SHA-256 digest stored in the environment."""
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


def enforce_rate_limit(request: Request) -> None:
    client_host = request.client.host if request.client else "unknown"
    if not rate_limiter.check(client_host):
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Try again later.",
            headers={"Retry-After": str(rate_limiter.window_seconds)},
        )
