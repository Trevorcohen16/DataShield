import hashlib

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.security import InMemoryRateLimiter

client = TestClient(app)


def test_authentication_is_optional_for_local_development(monkeypatch):
    monkeypatch.delenv("DATASHIELD_API_KEY_SHA256", raising=False)
    monkeypatch.setenv("DATASHIELD_REQUIRE_AUTH", "false")
    assert client.post("/api/v1/inspect", json={"text": "hello"}).status_code == 200


def test_authentication_rejects_missing_key_when_required(monkeypatch):
    monkeypatch.setenv("DATASHIELD_REQUIRE_AUTH", "true")
    monkeypatch.setenv("DATASHIELD_API_KEY_SHA256", hashlib.sha256(b"test-key").hexdigest())
    assert client.post("/api/v1/inspect", json={"text": "hello"}).status_code == 401


def test_authentication_accepts_matching_key(monkeypatch):
    monkeypatch.setenv("DATASHIELD_REQUIRE_AUTH", "true")
    monkeypatch.setenv("DATASHIELD_API_KEY_SHA256", hashlib.sha256(b"test-key").hexdigest())
    response = client.post(
        "/api/v1/inspect",
        headers={"X-API-Key": "test-key"},
        json={"text": "hello"},
    )
    assert response.status_code == 200


def test_authentication_fails_closed_when_digest_missing(monkeypatch):
    monkeypatch.setenv("DATASHIELD_REQUIRE_AUTH", "true")
    monkeypatch.delenv("DATASHIELD_API_KEY_SHA256", raising=False)
    assert client.post("/api/v1/inspect", json={"text": "hello"}).status_code == 503


def test_rate_limiter_enforces_sliding_window():
    limiter = InMemoryRateLimiter(limit=2, window_seconds=10)
    assert limiter.check("client-a", now=1)
    assert limiter.check("client-a", now=2)
    assert not limiter.check("client-a", now=3)
    assert limiter.check("client-a", now=12)


def test_rate_limiter_rejects_invalid_configuration():
    with pytest.raises(ValueError):
        InMemoryRateLimiter(limit=0)


def test_rate_limiter_keeps_client_windows_isolated():
    limiter = InMemoryRateLimiter(limit=1, window_seconds=10)
    assert limiter.check("client-a", now=1)
    assert not limiter.check("client-a", now=2)
    assert limiter.check("client-b", now=2)



def test_privacy_endpoint_returns_429_with_retry_after(monkeypatch):
    from app import security

    limiter = InMemoryRateLimiter(limit=1, window_seconds=30)
    monkeypatch.setattr(security, "rate_limiter", limiter)
    monkeypatch.delenv("DATASHIELD_API_KEY_SHA256", raising=False)
    monkeypatch.setenv("DATASHIELD_REQUIRE_AUTH", "false")

    first = client.post("/api/v1/inspect", json={"text": "hello"})
    second = client.post("/api/v1/inspect", json={"text": "hello"})

    assert first.status_code == 200
    assert second.status_code == 429
    assert second.headers["retry-after"] == "30"
    assert second.json()["detail"] == "Rate limit exceeded. Try again later."


def test_redis_limiter_fails_closed_when_shared_store_is_unavailable(monkeypatch):
    import redis
    from fastapi.testclient import TestClient

    from app import security

    class UnavailableRedis:
        def eval(self, *args, **kwargs):
            raise redis.ConnectionError("synthetic outage")

    monkeypatch.setattr(
        security,
        "rate_limiter",
        security.RedisRateLimiter(UnavailableRedis(), limit=2, window_seconds=15),
    )
    monkeypatch.delenv("DATASHIELD_API_KEY_SHA256", raising=False)
    monkeypatch.setenv("DATASHIELD_REQUIRE_AUTH", "false")

    response = TestClient(app).post("/api/v1/inspect", json={"text": "hello"})
    assert response.status_code == 503
    assert response.headers["retry-after"] == "15"
    assert response.json()["detail"] == "Shared rate limiting is temporarily unavailable"
