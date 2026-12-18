# Dashboard operator provisioning

This document defines the safe first-operator setup. It is deliberately separate from the public sign-in flow.

## Current state

- Better Auth email/password sign-in is enabled.
- Public sign-up is disabled.
- Dashboard session validation is server-side.
- The Better Auth Admin plugin is integrated on the server.
- The plugin owns the persisted user role field; DataShield does not declare a competing custom role field.
- DataShield defines three roles: `owner`, `admin`, and `viewer`.
- Only `owner` is configured as a Better Auth administrative role.
- All three dashboard roles intentionally lack Better Auth user/session administration permissions. Built-in role changes, bans, unbans, user deletion, and session administration are denied until atomic last-owner enforcement is implemented.
- The dashboard overview requires a valid session and the role allowlist remains enforced server-side.
- CI now creates a disposable PostgreSQL 16 service, applies the Better Auth schema, and runs Better Auth's schema check. This validates the schema against a clean temporary database only.
- The Better Auth schema has **not** been migrated on a production or shared database.
- No first operator has been provisioned.

Do not enable public sign-up to create the first operator. Do not insert Better Auth users or credential accounts with hand-written SQL, and do not implement password hashing independently.

## Role model

| Role | Intended capability |
| --- | --- |
| `owner` | Full DataShield dashboard control, including organization creation and API-key management. Better Auth user/session administration is deliberately disabled for now. |
| `admin` | Read organization metadata and issue/revoke API keys; cannot create organizations or perform Better Auth user/session administration. |
| `viewer` | Read-only dashboard and organization/API-key metadata access; cannot issue or revoke keys. |

The permission definitions live in `apps/web/lib/auth-permissions.ts`; `apps/web/lib/auth-permissions.test.ts` verifies that no dashboard role can change user roles, ban/delete users, or revoke sessions through the built-in Admin plugin permissions. The tested policy primitive in `apps/web/lib/operator-invariants.ts` prevents demoting or deleting the final active owner. It must be called inside the same database transaction/lock that applies a future role change or deletion; the primitive alone is not an enforcement boundary. They are a central policy vocabulary, not a substitute for server-side checks. Every future BFF handler and page must enforce the appropriate permission or role on the server. Hiding a button in the browser is not authorization.

## Schema validation and migration

The CI workflow uses an ephemeral PostgreSQL 16 service and runs these commands from `apps/web` after installing dependencies:

```bash
npx auth@1.7.30 migrate --yes --config ./lib/auth.ts
npx auth@1.7.30 check schema --config ./lib/auth.ts
```

This is a disposable test database. It proves that the configured Better Auth instance can create and validate its required schema from an empty database. It does not create a production migration file, access a shared database, or prove the production database is ready.

Before any shared or production migration:

1. Confirm the target database and its backup/recovery plan.
2. Confirm whether Better Auth will share the API database and PostgreSQL schema or use a dedicated database/schema. Keep the intended boundary explicit.
3. Review existing table names and ensure there are no collisions.
4. Use the pinned Better Auth CLI version matching the app's installed Better Auth release.
5. Apply only to the intended target, with a controlled change window and rollback/recovery plan.
6. Run `npx auth@1.7.30 check schema --config ./lib/auth.ts` against that target and verify the result.

Do not run the CI migration command with production credentials, and do not add real database credentials to GitHub Actions.

## First-owner provisioning

After the Admin plugin schema has been reviewed and applied to the intended database, create the first owner from a trusted operator environment using the official Better Auth CLI:

```bash
npx auth@1.7.30 create-admin --email <YOUR_OWNER_EMAIL> --name "DataShield Owner" --role owner --config ./lib/auth.ts
```

The CLI must run with the exact installed Better Auth version and the intended environment variables deliberately selected. The `owner` role is defined in DataShield's custom access-control configuration. Do not expose this command through an unauthenticated HTTP endpoint. Let the CLI prompt for the password rather than placing a password in shell history.

The official Admin plugin documentation describes custom roles, schema requirements, and the `create-admin` flow: https://better-auth.com/docs/plugins/admin. The CLI documentation describes migration, schema checking, and first-admin provisioning: https://better-auth.com/docs/concepts/cli.

## Required sequence before production sign-in

1. Verify the latest CI run passes the disposable PostgreSQL migration and schema check.
2. Decide and document the production database/schema boundary.
3. Review the target schema and backup/recovery plan.
4. Apply the schema to the intended database through a controlled operation.
5. Run the Better Auth schema check against the target.
6. Run the official CLI from a trusted operator environment to create the first `owner`.
7. Verify the persisted role is exactly `owner`, then sign in and verify the session.
8. Verify that all dashboard roles are denied Better Auth user/session administration operations; those operations remain disabled until transactional last-owner protection is implemented.
9. Add subsequent operators through an authenticated, audited invitation flow with least-privilege roles.
10. Keep public sign-up disabled.

Do not hand-write Better Auth user or credential rows. Do not create an owner until the target database, backup, migration diff, and recovery procedure have been reviewed.

## Operational safeguards

- Run provisioning only from a trusted operator environment with database access restricted to the required tables.
- Use a unique, high-entropy password and store it in a password manager.
- Require HTTPS in production.
- Never place the Better Auth database URL or server secrets in browser-exposed variables.
- Audit operator invitations, role changes, and session revocations without logging passwords, session tokens, or authentication cookies.
- Enforce the last-owner rule transactionally when implementing operator role changes and deletion; do not rely on a preflight count outside the write transaction.
- Have a documented recovery procedure before changing or removing the last owner.
