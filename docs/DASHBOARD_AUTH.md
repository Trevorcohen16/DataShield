# Dashboard authentication and backend integration

## Decision

Use Better Auth for dashboard operator identity, with PostgreSQL-backed sessions and server-side authorization. The Next.js application is the browser-facing boundary. The FastAPI bootstrap administrator credential remains server-only and is never sent to browser code.

This is an operator console, not yet a self-service customer identity system. Initial roles:

- `owner`: full workspace and operator administration.
- `admin`: organization and API-key administration.
- `viewer`: read-only access to permitted operational metadata.

Every administrative operation must check the authenticated session and role on the server before forwarding a request to FastAPI.

## Request flow

1. The browser signs in through Better Auth. Session cookies are HttpOnly, Secure in production, SameSite=Lax, and scoped to the dashboard origin.
2. A Next.js Route Handler reads and validates the session on the server.
3. The handler performs role authorization and validates the request body.
4. The handler forwards only the required operation to FastAPI using a server-only bootstrap credential.
5. FastAPI continues to enforce its own admin-key authentication, database constraints, and audit events.
6. The browser receives a constrained response. Raw bootstrap credentials are never returned.

The browser must never receive the bootstrap admin key, a database URL, or any secret-bearing environment variable. Do not use `NEXT_PUBLIC_` for secrets.

## Required implementation sequence

1. Add Better Auth with a PostgreSQL adapter and explicit trusted origins.
2. Add an operator role model and server-side authorization helpers. Do not trust role values supplied by the browser.
3. Add server-only Next.js Route Handlers as a backend-for-frontend (BFF). Start with organization listing/creation and API-key issue/revoke flows.
4. Add CSRF/origin protections appropriate to cookie-authenticated mutations, strict input validation, response allowlisting, and rate limits.
5. Add one-time API-key display: show the raw key only in the immediate creation response, require an explicit copy acknowledgement, and never persist it in browser storage or application logs.
6. Add audit correlation IDs and privacy-safe operational metadata. Never store inspected prompt text or detected values in dashboard history.
7. Add integration tests for unauthenticated access, role boundaries, origin/CSRF rejection, secret non-disclosure, and revoked sessions.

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


## Current code status (initial scaffold)

The web application now includes:

- Better Auth server configuration backed by PostgreSQL.
- HttpOnly session handling through Better Auth and the Next.js route handler.
- Email/password sign-in with public sign-up disabled.
- A server-only role authorization helper used by the dashboard overview route.
- Server-side session gating on the dashboard overview; signed-out visitors are redirected to the sign-in page.
- A sign-in page and environment-variable template.
- CI-only placeholder environment variables for typecheck/build; they are not real credentials and do not connect to a database.

The dashboard overview remains a non-sensitive development shell, but its server-rendered page now requires a valid operator session and redirects signed-out visitors to `/sign-in`. The sign-in page and Better Auth route remain public authentication entry points. Administrative pages and BFF forwarding routes are not yet implemented. Do not expose organization or API-key administration until every route uses `requireDashboardRole` and the relevant role checks are tested.

## Local database setup

1. Configure `apps/web/.env.local` from `.env.example` with a dedicated PostgreSQL connection string, a unique `BETTER_AUTH_SECRET` generated with `openssl rand -base64 32`, and the exact local dashboard origin.
2. From `apps/web`, install dependencies and run `npx auth@latest migrate` to create Better Auth's user, session, account, and verification tables.
3. Confirm the auth handler responds and test sign-in against the local database before deploying.

Use the same managed PostgreSQL service as the API only if connection limits and database permissions are planned. Prefer a dedicated database role with only the permissions Better Auth needs for its own tables. Do not reuse the FastAPI application's unrestricted database credentials in the browser; all database access remains server-side.

## Initial operator bootstrap

Public sign-up is deliberately disabled. The first owner account provisioning flow is not yet automated. Until a dedicated, one-time bootstrap command is implemented, do not temporarily enable public sign-up on an internet-accessible deployment. The bootstrap procedure must create the first operator in a controlled environment, promote exactly that account to `owner` using a server-side administrative operation, verify the role, and restore sign-up-disabled configuration before any public exposure.

## Remaining authentication work

- Automated one-time owner bootstrap and operator invitation.
- Email verification and password reset delivery configuration.
- Tests for session persistence, role denial, and secret non-disclosure.
- Protected dashboard route groups and server-side BFF handlers.
- CSRF/origin and rate-limit tests for mutating routes.
- Deployment-specific database migration and secret configuration.
