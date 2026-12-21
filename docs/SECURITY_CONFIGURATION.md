# API security configuration

## Authentication modes

Local development keeps authentication disabled by default. The API supports database-backed organization keys, a temporary single-key compatibility mode, and a separate bootstrap administrator credential.

### Database-backed organization keys

For an environment with migrated PostgreSQL tables and issued organization keys, configure:

- `DATASHIELD_DATABASE_AUTH_ENABLED=true`
- `DATASHIELD_DATABASE_URL=<SQLAlchemy PostgreSQL connection URL>`

When database authentication is enabled, `X-API-Key` is looked up in the `api_keys` table. The API checks the stored digest, key status, expiration, organization status, and endpoint scope. Missing, unknown, expired, revoked, or suspended-organization credentials receive HTTP 401. A valid key without the required `inspect` or `anonymize` scope receives HTTP 403.

**Database authentication does not fall back to the legacy global key.** If the database is unavailable, requests fail rather than silently accepting another credential mode. Apply all Alembic migrations before enabling this setting.

### Temporary single-key mode

For a transitional protected deployment, configure:

- `DATASHIELD_REQUIRE_AUTH=true`
- `DATASHIELD_API_KEY_SHA256=<lowercase SHA-256 hex digest of the client key>`

Generate a high-entropy random key outside the application, deliver it securely, and store only its SHA-256 digest in the server environment. Clients send the raw key over HTTPS in the `X-API-Key` header. This mode is retained for compatibility and local testing; it does not provide tenant identity or per-key scopes.

Generate a digest with:

```bash
python -c "import hashlib; print(hashlib.sha256(b'REPLACE_WITH_RANDOM_KEY').hexdigest())"
```

If legacy authentication is required but no digest is configured, protected endpoints fail closed with HTTP 503. Missing or incorrect keys receive HTTP 401. The health endpoint remains public and reveals no configuration.

### Bootstrap administrator credential

Administrative routes require a separate credential:

- `DATASHIELD_ADMIN_API_KEY_SHA256=<lowercase SHA-256 hex digest of a high-entropy admin secret>`
- Header: `X-DataShield-Admin-Key`

Generate the secret using a cryptographically secure generator, calculate its SHA-256 digest, and store the digest in a secrets manager or protected deployment environment. Never reuse a customer API key as the administrator credential. If the digest is absent, administrative routes fail closed with HTTP 503; missing or incorrect credentials receive HTTP 401.

This is a bootstrap operator credential, not a complete human identity and access management system. Keep the admin routes behind a private network, VPN, or tightly restricted gateway, rotate the secret, and do not expose it in browser or mobile code. Before offering self-service administration, replace or wrap this mechanism with an audited identity provider, role-based access control, and per-operator audit identity.

### Next.js dashboard BFF configuration

When the dashboard is connected to FastAPI, use one high-entropy secret value with two deliberately different environment representations:

- Next.js server environment: `DATASHIELD_ADMIN_API_KEY=<raw secret>`
- FastAPI server environment: `DATASHIELD_ADMIN_API_KEY_SHA256=<SHA-256 digest of that same secret>`
- Next.js server environment: `DATASHIELD_API_BASE_URL=https://<your-api-host>`

The Next.js BFF sends the raw secret in `X-DataShield-Admin-Key` from server to server. The browser never receives it. The dashboard BFF rejects non-HTTPS API URLs in production and does not follow redirects, preventing the credential from being forwarded to a redirect destination. Never prefix these variables with `NEXT_PUBLIC_`. Keep the raw secret in the Next.js deployment secret store and the digest in the FastAPI secret store. Do not commit either value.


## Rate limiting

The API enforces two independent limits for database-authenticated customer requests: a per-key limit of 60 requests per 60 seconds and an organization-wide limit of 600 requests per 60 seconds by default. Configure them with `DATASHIELD_RATE_LIMIT`, `DATASHIELD_RATE_WINDOW_SECONDS`, `DATASHIELD_ORG_RATE_LIMIT`, and `DATASHIELD_ORG_RATE_WINDOW_SECONDS`. This prevents an organization from bypassing its shared allowance by creating multiple API keys. Legacy/local and administrative requests are bucketed by client IP and use the per-key/IP limit.

For a shared limiter across workers and replicas, configure:

- `DATASHIELD_REDIS_URL=redis://<redis-host>:6379/0`

When this variable is present, the API uses an atomic Redis sorted-set sliding window. Each request is recorded through one Lua script, expired entries are pruned atomically, and keys receive a TTL. The identity is SHA-256 hashed before it is used in the Redis key; raw API keys and client identity strings are not stored as key names. If Redis is unavailable, protected requests fail closed with HTTP 503 rather than silently falling back to a per-process limiter. Without a Redis URL, the in-memory limiter remains available for local development and single-process tests only.

Use a private Redis network, TLS/authentication where supported by the provider, and a dedicated least-privilege Redis credential. Deploy behind a correctly configured trusted proxy; do not blindly trust forwarded-IP headers. These are initial fixed-policy quotas implemented with a sliding-window algorithm. For database-authenticated organization keys, successful inspection/anonymization requests create usage events containing only organization ID, API-key ID, operation, submitted character count, processing duration, and timestamp. No submitted text, detected values, offsets, or findings are stored. Bootstrap-admin-only usage summaries are available at `GET /api/v1/admin/organizations/{organization_id}/usage`, with optional ISO-8601 `period_start` and `period_end` filters. Configurable plan tiers, dashboard usage views, gateway-level abuse controls, and operational resilience testing remain future work.

## Before public launch

- Terminate TLS and use HTTPS for all remote clients.
- Keep API keys, administrator credentials, and database credentials in a secrets manager.
- Restrict administrative routes at the network/gateway layer.
- Never put private API keys in browser code or public mobile bundles.
- Configure gateway body-size limits and request timeouts.
- Use shared rate limiting for multiple workers/replicas and consider organization-level quotas.
- Keep request bodies and API keys out of logs and traces.
- Monitor aggregate status and latency without recording submitted text.
