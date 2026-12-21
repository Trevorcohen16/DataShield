import os
import uuid

import pytest
import redis

from app.security import RedisRateLimiter

REDIS_URL = os.getenv("DATASHIELD_TEST_REDIS_URL")


@pytest.fixture
def redis_client():
    if not REDIS_URL:
        pytest.skip("DATASHIELD_TEST_REDIS_URL is not configured")
    client = redis.Redis.from_url(REDIS_URL, decode_responses=True)
    try:
        client.ping()
    except redis.RedisError:
        pytest.skip("Redis test service is unavailable")
    yield client
    client.close()


def test_redis_limit_is_shared_across_limiter_instances(redis_client):
    identity = f"integration:{uuid.uuid4()}"
    first = RedisRateLimiter(redis_client, limit=2, window_seconds=30)
    second = RedisRateLimiter(redis_client, limit=2, window_seconds=30)

    assert first.check(identity)
    assert second.check(identity)
    assert not first.check(identity)


def test_redis_limit_isolated_by_identity(redis_client):
    identity_a = f"integration-a:{uuid.uuid4()}"
    identity_b = f"integration-b:{uuid.uuid4()}"
    limiter = RedisRateLimiter(redis_client, limit=1, window_seconds=30)

    assert limiter.check(identity_a)
    assert not limiter.check(identity_a)
    assert limiter.check(identity_b)


def test_redis_keys_do_not_contain_raw_identity(redis_client):
    identity = f"private-client-identity:{uuid.uuid4()}"
    limiter = RedisRateLimiter(redis_client, limit=1, window_seconds=30)

    assert limiter.check(identity)
    keys = redis_client.scan_iter(match=f"{limiter.namespace}:*")
    assert all(identity not in key for key in keys)


def test_organization_quota_is_shared_across_instances(redis_client):
    organization_id = f"organization:{uuid.uuid4()}"
    first = RedisRateLimiter(
        redis_client,
        limit=2,
        window_seconds=30,
        namespace="datashield:test:organization:v1",
    )
    second = RedisRateLimiter(
        redis_client,
        limit=2,
        window_seconds=30,
        namespace="datashield:test:organization:v1",
    )

    assert first.check(organization_id)
    assert second.check(organization_id)
    assert not first.check(organization_id)
