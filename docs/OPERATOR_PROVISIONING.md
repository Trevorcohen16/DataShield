# Dashboard operator provisioning

This document defines the safe first-operator setup. It is deliberately separate from the public sign-in flow.

## Current state

- Better Auth email/password sign-in is enabled.
- Public sign-up is disabled.
- Dashboard session validation is server-side.
- Dashboard role values are validated against the allowlist `owner`, `admin`, and `viewer`; unknown values fail closed.
- The dashboard overview requires a valid session.
- The Better Auth database schema has **not** yet been migrated on a live database.
- No first operator has been provisioned by this repository workflow.

Do not enable public sign-up to create the first operator. Do not insert Better Auth users or credential accounts with hand-written SQL, and do not implement password hashing independently.

## Provisioning design

Use Better Auth's supported Admin plugin and its official `create-admin` CLI after the plugin is deliberately integrated and its schema migration is applied.

The documented flow is:

1. Add the Better Auth Admin plugin to the server configuration.
2. Define DataShield's operator access-control roles and permissions explicitly. Keep the highest-privilege operator role separate from ordinary workspace administrators and read-only viewers.
3. Remove the hand-declared `user.role` additional field if the Admin plugin becomes the source of that field; avoid defining the same schema field twice.
4. Configure the client plugin only if the browser needs its typed admin client. Sensitive provisioning and administrative operations should still run server-side.
5. Generate/review and apply the Better Auth schema migration against the intended PostgreSQL database.
6. Run the official CLI `create-admin` command from a trusted operator environment to create the first privileged account. Do not expose this command through an unauthenticated HTTP endpoint.
7. Verify the resulting user role in the database and through a real sign-in. Confirm a viewer cannot access admin-only server routes.
8. Keep public sign-up disabled. Add subsequent operators through an authenticated, audited invitation flow with least-privilege roles.

Official reference: [Better Auth Admin plugin](https://better-auth.com/docs/plugins/admin). Its documentation describes the Admin plugin schema migration and the `npx auth@latest create-admin` first-admin command. The exact CLI role and custom access-control configuration must be verified against the installed Better Auth version before execution.

## Why provisioning is not implemented yet

The current application defines `owner`, `admin`, and `viewer` as a custom additional field. The Better Auth Admin plugin also manages a role field and adds its own schema requirements. Enabling the plugin without reconciling those definitions risks a schema/type conflict or an unintended role model.

The next implementation step is therefore to align the role model with the installed Better Auth version, review the generated schema, and add tests before running a database migration. No credentials, passwords, or bootstrap secrets belong in source control or CI logs.

## Operational safeguards

- Run provisioning only from a trusted local/CI operator environment with database access restricted to the required tables.
- Use a unique, high-entropy password and store it in a password manager.
- Require HTTPS in production.
- Never place the Better Auth database URL or server secrets in browser-exposed variables.
- Audit operator invitations, role changes, and session revocations without logging passwords, session tokens, or authentication cookies.
- Have a documented recovery procedure before changing or removing the last owner.
