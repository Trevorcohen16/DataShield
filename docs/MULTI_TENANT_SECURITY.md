# Multi-tenant identity and API key data model

## Current milestone

The organization/API-key database schema, Alembic migration, and isolated credential lifecycle service are implemented and covered by tests. The service supports issuance, digest-only storage, scope checks, expiry, revocation, organization suspension checks, and last-use timestamps.

**The HTTP API still uses the temporary environment-configured single-key authenticator.** Database-backed credentials are not yet wired into request dependencies, and there are no public organization or key-management endpoints. Do not treat the new service as a production-ready key management interface.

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

The lifecycle service generates a credential using 256 bits of cryptographically secure randomness, returns the complete value only to the issuance caller, and persists only its SHA-256 digest. Authentication locates a record by its non-secret prefix, hashes the presented credential, compares digests in constant time, and rejects inactive, revoked, expired, or suspended-organization credentials.

Never log or persist the raw key. The issuance caller must display it once and must not include it in analytics, error reports, or audit events.

## Scopes

The supported data-plane scopes are `inspect` and `anonymize`. A credential must not implicitly gain permissions that are not explicitly assigned. Management operations require separate administrative authorization, not these data-plane scopes.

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
- Wire authentication to a request-scoped database session and remove the legacy global-key mode only after a safe migration plan.
- Rate-limit by authenticated key/tenant with a shared store.
- Ensure all customer-owned queries are tenant-scoped.
- Add authenticated key-management endpoints with separate admin authorization.
- Audit key lifecycle events without recording secrets.
- Keep database backups encrypted and access-controlled.
