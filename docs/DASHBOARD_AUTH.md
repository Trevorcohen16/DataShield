# Dashboard authentication and backend integration

## Decision

Use Better Auth for dashboard operator identity, with PostgreSQL-backed sessions and server-side authorization. The Next.js application is the browser-facing boundary. The FastAPI bootstrap administrator credential remains server-only and is never sent to browser code.

This is an operator console, not yet a self-service customer identity system. Better Auth's Admin plugin owns the persisted user role field. DataShield defines these roles in `apps/web/lib/auth-permissions.ts`:

- `owner`: full workspace and operator administration; the only Better Auth administrative role.
- `admin`: day-to-day dashboard administration with limited organization/API-key permissions.
- `viewer`: read-only dashboard, organization, and API-key metadata access.

The role is managed by Better Auth and public sign-up is disabled. Every administrative operation must check the authenticated session and role/permission on the server before forwarding a request to FastAPI.

## Request flow

1. The browser signs in through Better Auth. Session cookies are HttpOnly, Secure in production, SameSite=Lax, and scoped to the dashboard origin.
2. A Next.js Route Handler or Server Component reads and validates the session on the server.
3. The handler performs role authorization and validates the request body.
4. The handler forwards only the required operation to FastAPI using a server-only bootstrap credential.
5. FastAPI continues to enforce its own admin-key authentication, database constraints, and audit events.
6. The browser receives a constrained response. Raw bootstrap credentials are never returned.

The browser must never receive the bootstrap admin key, a database URL, or any secret-bearing environment variable. Do not use `NEXT_PUBLIC_` for secrets.

## Role and permission model

The Better Auth Admin plugin is configured with custom access control. Its built-in user/session administrative permissions are granted only to `owner`. DataShield dashboard permissions are separately defined for `owner`, `admin`, and `viewer`. Viewers can read organization and key metadata but cannot issue or revoke credentials; admins can issue/revoke keys but cannot create organizations.

The current `requireDashboardRole` helper validates the database-backed role against a closed allowlist and fails closed for unknown values. It protects the overview route. Future routes must use server-side permission checks appropriate to the operation; hiding a UI control is not authorization.

## Required implementation sequence

1. [x] Add Better Auth with a PostgreSQL adapter and explicit trusted origins.
2. [x] Add the Admin plugin, explicit operator roles, and server-side authorization helper.
3. [x] Add a CI schema smoke test using a disposable PostgreSQL 16 service.
4. [ ] Review and apply the Better Auth schema to the intended shared/production database.
5. [ ] Provision the first owner from a trusted operator environment with the supported CLI.
6. [x] Add server-only Next.js BFF reads and mutations for organization/key metadata listing, organization creation, and API-key issue/revoke flows.
7. [x] Add exact same-origin checks, strict JSON size/shape validation, role gates, response allowlists, and no-store responses to the initial mutation routes.
8. [ ] Add BFF rate limits and broader CSRF/session integration tests for all current and future routes.
9. [x] Build the one-time API-key display UI: show the raw key only in the immediate creation response, provide copy/dismiss controls, and never persist it in browser storage or application logs.
10. [ ] Add audit correlation IDs and privacy-safe operational metadata. Never store inspected prompt text or detected values in dashboard history.
11. [ ] Add integration tests for unauthenticated access, role boundaries, origin/CSRF rejection, secret non-disclosure, and revoked sessions.

## Network and deployment boundary

Prefer a private network between Next.js and FastAPI. If the API must be internet reachable, restrict administrative routes at the gateway as well as in application code. The BFF is not a substitute for TLS, gateway controls, secret management, or FastAPI authentication.

The initial bootstrap administrator key is a temporary deployment credential, not a scalable human identity system. Restrict who can access it, rotate it, and plan a migration to narrowly scoped operator credentials before commercial multi-tenant operation.

## Explicit non-goals for the first dashboard-auth milestone

- Public end-user/customer sign-up.
- Customer billing or subscription management.
- Exposing FastAPI admin endpoints directly to browser JavaScript.
- Storing raw prompts, PII, API keys, or secret values in analytics.
- Treating a successful login as proof that the deployment is production-secure.

## Acceptance criteria

- A signed-out visitor cannot read or mutate administrative data.
- A viewer cannot create organizations, issue keys, or revoke keys.
- An admin cannot modify owner/operator membership.
- The bootstrap key exists only in server runtime configuration.
- API keys are shown once and are not logged or persisted by the dashboard.
- Security tests cover denied paths as well as successful paths.

## Current code status

The web application includes:

- Better Auth server configuration backed by PostgreSQL.
- Better Auth Admin plugin with custom `owner`, `admin`, and `viewer` roles.
- HttpOnly session handling through Better Auth and the Next.js route handler.
- Email/password sign-in with public sign-up disabled.
- A server-only role authorization helper used by the dashboard overview route.
- A sign-in page and environment-variable template.
- Origin-checked, role-protected BFF mutation routes for organization creation (owner only), API-key issue, and key revocation (owner/admin).
- Strict input validation and allowlisted upstream response shapes; raw API keys are returned only by the issuance route and responses are marked no-store.
- Server-only FastAPI base URL and bootstrap credential configuration; the raw admin key is never sent to browser code.
- Read routes for organization and API-key metadata; the list responses explicitly exclude raw API keys and stored key digests.
- CI-only placeholder credentials and an ephemeral PostgreSQL service. CI applies the Better Auth schema to that disposable database and runs `check schema`; it never connects to a shared or production database.

The dashboard overview remains a non-sensitive development shell, but its server-rendered page requires a valid operator session and redirects signed-out visitors to `/sign-in`. The sign-in page and Better Auth route remain public authentication entry points. The organization management UI now consumes the BFF read/mutation routes. It supports organization creation, API-key issuance and revocation, safe metadata listing, and one-time in-memory key display with copy/dismiss controls. The raw key is not written to local storage. The UI and BFF have passed CI typecheck/build, but they have not yet been integration-tested against a live FastAPI service. Per-organization operator membership and comprehensive denied-path/session tests remain pending. Do not treat the current global operator roles as tenant membership or expose these operations publicly before deployment configuration and security tests are complete.

## Local database setup

1. Configure `apps/web/.env.local` from `.env.example` with a dedicated PostgreSQL connection string, a unique `BETTER_AUTH_SECRET` generated with `openssl rand -base64 32`, and the exact local dashboard origin.
2. From `apps/web`, install dependencies and run `npx auth@1.7.30 migrate --yes --config ./lib/auth.ts` against a local disposable database.
3. Run `npx auth@1.7.30 check schema --config ./lib/auth.ts`.
4. Confirm the auth handler responds and test sign-in against the local database.

Use the same managed PostgreSQL service as the API only if connection limits and database permissions are planned. Prefer a dedicated database role with only the permissions Better Auth needs for its own tables. Do not reuse the FastAPI application's unrestricted database credentials in the browser; all database access remains server-side.

## Initial operator bootstrap

Public sign-up is deliberately disabled. After the intended database schema has been reviewed and applied, create the first owner from a trusted operator environment using:

```bash
npx auth@1.7.30 create-admin --email <YOUR_OWNER_EMAIL> --name "DataShield Owner" --role owner --config ./lib/auth.ts
```

Let the CLI prompt for the password rather than placing it in shell history. Verify the persisted role and sign-in. Do not run this command until the database target, backup/recovery plan, and environment variables have been checked. See [OPERATOR_PROVISIONING.md](./OPERATOR_PROVISIONING.md).

## Remaining authentication work

- Apply the Better Auth schema to the intended shared/production database.
- Provision and verify the first owner.
- Audited operator invitations and role changes.
- Email verification and password reset delivery configuration.
- Integration tests for session persistence, role denial, and secret non-disclosure.
- Protected dashboard route groups and server-side BFF handlers.
- CSRF/origin and rate-limit tests for mutating routes.
- Deployment-specific migration and secret configuration.
