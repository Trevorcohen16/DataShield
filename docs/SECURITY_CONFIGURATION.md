# API security configuration

## Authentication modes

Local development keeps authentication disabled by default. The API supports two explicit authentication modes.

### Database-backed organization keys

For an environment with migrated PostgreSQL tables and issued organization keys, configure:

- `DATASHIELD_DATABASE_AUTH_ENABLED=true`
- `DATASHIELD_DATABASE_URL=<SQLAlchemy PostgreSQL connection URL>`

When database authentication is enabled, `X-API-Key` is looked up in the `api_keys` table. The API checks the stored digest, key status, expiration, organization status, and endpoint scope. Missing, unknown, expired, revoked, or suspended-organization credentials receive HTTP 401. A valid key without the required `inspect` or `anonymize` scope receives HTTP 403.

**Database authentication does not fall back to the legacy global key.** If the database is unavailable, requests fail rather than silently accepting another credential mode. Apply the Alembic migration before enabling this setting.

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

## Rate limiting

The current implementation allows 60 requests per API key per 60-second sliding window in database-auth mode, or per client IP in legacy/local mode. Configure with `DATASHIELD_RATE_LIMIT` and `DATASHIELD_RATE_WINDOW_SECONDS`.

**Limitation:** this limiter is in-memory and local to one process. It resets on restart and does not coordinate workers or replicas. Use a shared Redis-backed limiter or gateway limits before horizontal scaling. Deploy behind a correctly configured trusted proxy; do not blindly trust forwarded-IP headers.

## Before public launch

- Terminate TLS and use HTTPS for all remote clients.
- Keep API keys and database credentials in a secrets manager.
- Never put private API keys in browser code or public mobile bundles.
- Configure gateway body-size limits and request timeouts.
- Add separately authorized organization and key-management endpoints.
- Use shared rate limiting for multiple workers/replicas.
- Keep request bodies and API keys out of logs and traces.
- Monitor aggregate status and latency without recording submitted text.
