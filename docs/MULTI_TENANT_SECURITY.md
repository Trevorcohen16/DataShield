# Multi-tenant identity and API key data model

## Current milestone

This milestone introduces the persistent schema only. The API still uses the temporary environment-configured single-key authenticator. Organization provisioning, key issuance, key verification against PostgreSQL, revocation endpoints, and tenant-aware usage accounting are not enabled yet.

## Tenant model

An organization is the tenant boundary. Every customer-owned resource introduced later must carry an `organization_id`, and every query must be scoped to the authenticated organization. Never trust an organization identifier supplied by the caller as proof of access.

## API key model

Each API key record contains:
- A UUID identifier.
- The owning organization.
- A human-readable label.
- A non-secret key prefix used to find the record.
- A SHA-256 digest of the high-entropy secret.
- Explicit scopes.
- Creation, expiry, last-use, and revocation timestamps.
- An active flag for administrative suspension.

The raw credential is intentionally absent from the schema. A future issuance flow should generate at least 256 bits of cryptographically secure randomness, display the complete key only once, and persist only its digest. Authentication should locate a record by prefix, hash the supplied key, compare digests in constant time, then reject inactive, revoked, expired, or suspended-organization credentials.

## Scopes

The initial intended scopes are `inspect` and `anonymize`. A credential must not implicitly gain permissions that are not explicitly assigned. Management operations should use separate administrative authorization, not these data-plane scopes.

## Migrations

Install dependencies and run from `apps/api`:

```bash
pip install -r ../../requirements-dev.txt
alembic upgrade head
```

Set `DATASHIELD_DATABASE_URL` to the target PostgreSQL connection string before running migrations. The checked-in docker-compose credentials are for local development only.

## Security requirements before enabling database-backed keys

- Use TLS and a secrets manager for database credentials.
- Restrict database network access and use a least-privilege application role.
- Never log raw API keys, request bodies, or sensitive text.
- Rate-limit by authenticated key/tenant with a shared store.
- Ensure all customer-owned queries are tenant-scoped.
- Add key creation, one-time display, revocation, expiry, and rotation tests.
- Audit key lifecycle events without recording secrets.
- Keep database backups encrypted and access-controlled.
