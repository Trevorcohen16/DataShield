# Dashboard operator provisioning

This document defines the safe first-operator setup. It is deliberately separate from the public sign-in flow.

## Current state

- Better Auth email/password sign-in is enabled.
- Public sign-up is disabled.
- Dashboard session validation is server-side.
- The Better Auth Admin plugin is integrated on the server.
- The plugin owns the persisted user role field; DataShield no longer declares a competing custom role field.
- DataShield defines three roles: `owner`, `admin`, and `viewer`.
- Only `owner` is configured as a Better Auth administrative role.
- The dashboard overview requires a valid session and the role allowlist remains enforced server-side.
- The Better Auth database schema has **not** yet been migrated on a live database.
- No first operator has been provisioned by this repository workflow.

Do not enable public sign-up to create the first operator. Do not insert Better Auth users or credential accounts with hand-written SQL, and do not implement password hashing independently.

## Role model

| Role | Intended capability |
| --- | --- |
| `owner` | Full operator control, including Better Auth administrative operations and all DataShield dashboard permissions. |
| `admin` | Day-to-day dashboard administration and limited organization/API-key permissions; not a Better Auth super-administrator. |
| `viewer` | Read-only dashboard access. |

The permission definitions live in `apps/web/lib/auth-permissions.ts`. They are a central policy vocabulary, not a substitute for server-side checks. Every future BFF handler and page must enforce the appropriate permission or role on the server. Hiding a button in the browser is not authorization.

## First-owner provisioning

After the Admin plugin has been integrated and its schema migration has been reviewed and applied to the intended PostgreSQL database, create the first owner from a trusted operator environment using the official Better Auth CLI:

```bash
npx auth@latest create-admin --email owner@example.com --name "DataShield Owner" --role owner
```

The CLI command must be run with the exact installed Better Auth version and the production environment variables deliberately selected. Confirm the CLI version supports the custom `owner` role before running it. Do not expose this command through an unauthenticated HTTP endpoint.

The official Admin plugin documentation describes the plugin schema migration and `create-admin` flow: https://better-auth.com/docs/plugins/admin.

## Required sequence before production sign-in

1. Confirm the installed Better Auth version and its CLI behavior for custom roles.
2. Generate the Better Auth schema migration from the configured auth instance; review the generated SQL before applying it.
3. Apply the migration to the intended PostgreSQL database using a controlled deployment process.
4. Run the official CLI from a trusted operator environment to create the first `owner`.
5. Verify the persisted role is exactly `owner`, then sign in and verify the session.
6. Verify that `admin` and `viewer` accounts cannot access Better Auth administrative operations.
7. Add subsequent operators through an authenticated, audited invitation flow with least-privilege roles.
8. Keep public sign-up disabled.

Do not hand-write Better Auth user or credential rows. Do not run a production migration or create an owner until the target database, backup, migration diff, and recovery procedure have been reviewed.

## Operational safeguards

- Run provisioning only from a trusted operator environment with database access restricted to the required tables.
- Use a unique, high-entropy password and store it in a password manager.
- Require HTTPS in production.
- Never place the Better Auth database URL or server secrets in browser-exposed variables.
- Audit operator invitations, role changes, and session revocations without logging passwords, session tokens, or authentication cookies.
- Have a documented recovery procedure before changing or removing the last owner.
