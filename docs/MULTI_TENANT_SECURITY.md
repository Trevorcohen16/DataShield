# Multi-tenant identity and API key data model

## Current milestone

The organization/API-key database schema, Alembic migration, credential lifecycle service, and data-plane HTTP authentication dependency are implemented. The privacy endpoints can authenticate database-backed keys, enforce `inspect` and `anonymize` scopes, reject revoked/expired keys and suspended organizations, update last-use timestamps, and rate-limit by key identity.

Database-backed authentication is enabled explicitly with `DATASHIELD_DATABASE_AUTH_ENABLED=true`. It does not fall back to the temporary global-key mode. Apply the database migration and provision organization keys before enabling it.

There are **not yet any public organization-provisioning or key-management HTTP endpoints**. Credential issuance and revocation are currently service-layer operations for trusted backend code and administrative tooling. Do not expose these functions directly to untrusted clients.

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

## Scopes and authorization

The supported data-plane scopes are `inspect` and `anonymize`. A credential must not implicitly gain permissions that are not explicitly assigned. Management operations require separate administrative authorization, not these data-plane scopes. The current HTTP API does not expose management routes.

## Migrations

Install dependencies and run from `apps/api`:

```bash
pip install -r ../../requirements-dev.txt
alembic upgrade head
```

Set `DATASHIELD_DATABASE_URL` to the target PostgreSQL connection string before running migrations. The checked-in docker-compose credentials are for local development only.

## Remaining security work before public launch

- Add separately authorized organization provisioning and key-management endpoints.
- Use a dedicated administrative identity/provider; never reuse data-plane API keys for management.
- Add audit events for key creation, revocation, rotation, and organization suspension without recording secrets.
- Use TLS and a secrets manager for database credentials.
- Restrict database network access and use a least-privilege application role.
- Rate-limit using a shared store and consider organization-level quotas.
- Ensure every future customer-owned query is tenant-scoped.
- Keep database backups encrypted and access-controlled.
