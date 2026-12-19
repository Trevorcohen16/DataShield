# Multi-tenant identity and API key data model

## Current milestone

The organization/API-key database schema, Alembic migrations, credential lifecycle service, data-plane authentication, and bootstrap administrative endpoints are implemented. Privacy endpoints authenticate database-backed keys, enforce `inspect` and `anonymize` scopes, reject revoked/expired keys and suspended organizations, update last-use timestamps, and rate-limit by key identity.

Trusted administrators can create organizations, issue organization-scoped keys, and revoke keys through separate administrative routes. These routes use `X-DataShield-Admin-Key`, configured independently from customer credentials. Administrative mutations are recorded in an audit table without raw credentials or submitted privacy text.

Database-backed data-plane authentication is enabled explicitly with `DATASHIELD_DATABASE_AUTH_ENABLED=true`. It does not fall back to the temporary global-key mode. Apply all database migrations before enabling it.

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

The raw API key is returned only in the successful issuance response. It cannot be retrieved later. Never log or persist the raw key.

## Administrative access

Current administrative routes:

- `GET /api/v1/admin/organizations` — paginated organization metadata.
- `POST /api/v1/admin/organizations` — create an organization.
- `GET /api/v1/admin/organizations/{organization_id}/keys` — paginated safe key metadata, never raw credentials or digests.
- `POST /api/v1/admin/organizations/{organization_id}/keys` — issue a key once.
- `DELETE /api/v1/admin/keys/{key_id}` — revoke a key.

They use a separate bootstrap administrator secret. This is intended for trusted operator tooling behind a private network, VPN, or restricted gateway. It is not yet a full human identity provider or fine-grained operator RBAC system. Do not expose this secret in frontend/mobile code or give it to customers.

## Audit events

The `audit_events` table records organization/key creation and key revocation with actor type, action, resource identifiers, safe metadata, and timestamps. It deliberately excludes raw API keys and request text. Audit events should be retained and monitored under an explicit operational retention policy.

## Tenant-isolation verification

The PostgreSQL CI integration suite creates two independent organizations and verifies that the organization-key listing returns only the selected tenant's credentials. It also creates distinct audit events and verifies that filtering audit records by one organization never returns the other organization's event. The suite exercises the real administrative API routes to prove that missing credentials and customer API keys cannot access bootstrap administration, that key issuance returns a one-time secret, and that later key metadata omits both the secret and stored digest. It also verifies that database-backed authentication rejects inactive and expired credentials. These checks run against the real PostgreSQL schema after Alembic migrations.

This is an initial isolation regression test, not a complete tenant-isolation proof: the current product has no persistent customer scan/history resources yet, and future customer-owned tables and queries must receive equivalent positive and negative cross-tenant tests. The bootstrap administrator can intentionally query across organizations; it remains a privileged operator interface, not a customer-facing tenant API.

## Migrations

Install dependencies and run from `apps/api`:

```bash
pip install -r ../../requirements-dev.txt
alembic upgrade head
```

Set `DATASHIELD_DATABASE_URL` to the target PostgreSQL connection string before running migrations. The checked-in docker-compose credentials are for local development only.

## Remaining security work before public launch

- Replace or wrap the bootstrap administrator secret with an identity provider and operator RBAC.
- Add admin key rotation and an emergency break-glass procedure.
- Add audit event retention, export, and tamper-resistance controls.
- Use TLS and a secrets manager for database credentials.
- Restrict database network access and use a least-privilege application role.
- Rate-limit using a shared store and consider organization-level quotas.
- Ensure every future customer-owned query is tenant-scoped.
- Keep database backups encrypted and access-controlled.
