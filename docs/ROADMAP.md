# DataShield roadmap

This roadmap distinguishes implemented foundations from production-ready capabilities. A checked box means code and tests exist; it does not imply that the system has been deployed or independently security-audited.

## Milestone 0 — Repository foundation

- [x] Initial repository structure and core documentation
- [x] FastAPI application skeleton
- [x] Local PostgreSQL and Redis services
- [x] CI validation for backend, SDKs, web build, benchmark, and lint
- [ ] Dependency lockfiles and reproducible release builds
- [ ] Verify clean installation on supported environments

## Milestone 1 — Reliable text inspection

- [x] Define entity allowlist and confidence thresholds
- [x] Add initial secret recognizers with synthetic fixtures
- [x] Add deterministic redaction policies
- [x] Add initial synthetic exact-span precision/recall benchmark
- [x] Add request input limits
- [ ] Expand labelled datasets and measure per-entity false positives/negatives
- [ ] Improve multilingual and country-specific coverage
- [ ] Add stable public error envelope

## Milestone 2 — Developer integration

- [x] Versioned API contract
- [x] Python SDK
- [x] TypeScript SDK
- [x] SDK API-key configuration
- [x] Integration tests and usage documentation
- [ ] Publish versioned SDK packages and compatibility policy
- [ ] Add more integration examples

## Milestone 3 — Identity and tenant foundation

- [x] PostgreSQL organization and API-key models
- [x] Alembic migrations
- [x] Secure API-key generation and digest-only persistence
- [x] Scope-aware database authentication
- [x] Key expiry, revocation, and organization suspension checks
- [x] Add PostgreSQL CI integration coverage for Alembic migrations, tenant-scoped keys, scope enforcement, suspension, revocation, and audit persistence
- [x] Add initial two-organization PostgreSQL regression tests for API-key listing and audit-event tenant filters
- [x] Extend PostgreSQL integration coverage for bootstrap-admin credential separation, one-time key disclosure, safe key metadata, and inactive/expired key rejection
- [x] Separate bootstrap administrator authentication
- [x] Organization creation and API-key issue/revoke endpoints
- [x] Privacy-safe administrative audit events
- [x] Per-key in-process rate limiting
- [x] Add API-level rate-limit response regression test (HTTP 429 and Retry-After)
- [x] Test that rate-limit windows are isolated between client identities
- [x] Select dashboard identity architecture (Better Auth, PostgreSQL sessions, server-side roles, Next.js BFF)
- [x] Add Better Auth PostgreSQL server configuration and Next.js auth route
- [x] Add invitation-only email/password sign-in screen (public sign-up disabled)
- [x] Add server-side role authorization helper
- [x] Integrate Better Auth Admin plugin with explicit owner/admin/viewer role definitions
- [x] Disable built-in Better Auth user/session mutation permissions until atomic owner protection is enforced
- [x] Document first-owner provisioning steps and migration prerequisites
- [ ] Apply reviewed Better Auth schema migration to the target database
- [x] Validate Better Auth schema migration and schema check against disposable PostgreSQL in CI
- [ ] Provision and verify the first owner using the supported Better Auth CLI
- [ ] Implement audited operator invitations and role changes
- [x] Add a tested last-owner protection policy primitive for future role-change/deletion transactions
- [ ] Enforce the last-owner invariant inside transactional operator role-change/deletion handlers
- [x] Record the required atomicity guarantees and defer unsafe role-management implementation in ADR-0001
- [x] Add unit tests for dashboard role authorization policy
- [x] Add initial origin-checked, role-protected BFF mutations for organization creation and API-key issue/revoke
- [x] Add safe organization and API-key metadata listing endpoints and BFF reads
- [x] Add paginated, filterable audit-event metadata API that omits free-form details
- [x] Add protected dashboard BFF route with strict audit metadata allowlisting
- [x] Add read-only activity page with filters and pagination
- [x] Add BFF and response-sanitization tests for audit activity
- [ ] Add per-organization operator membership and remaining BFF operations
- [x] Add unit tests for BFF input validation, canonical Origin checks, and upstream response allowlists
- [x] Add unit tests for shared BFF route authorization, origin, cache, and bounded-body helpers
- [x] Enforce the 8 KB dashboard BFF JSON body limit while streaming, including chunked requests without Content-Length
- [x] Add unit tests for server-side admin API credential forwarding, HTTPS enforcement, redirect rejection, and sanitized failures
- [x] Add route-level BFF tests for role boundaries, origin rejection, no-store responses, safe metadata, and one-time key disclosure
- [x] Add authorization unit test proving a revoked current session is denied on the next session check
- [x] Add route-level test proving a protected BFF route denies access after the authorization boundary reports a revoked session
- [x] Add route-level test proving a revoked operator session cannot perform an API-key revocation
- [ ] Add end-to-end session-revocation tests using real Better Auth sessions and PostgreSQL (deferred: adapter-created session did not authenticate through the signed-cookie boundary)
- [x] Verify live dashboard BFF → FastAPI → PostgreSQL integration test in CI
- [ ] Add explicit BFF abuse/rate-limit tests
- [x] Shared Redis sliding-window rate limiting with Redis-backed CI coverage
- [x] Initial shared organization-wide request quotas across API keys
- [x] Persist privacy-safe request usage metadata without submitted text or findings\n- [x] Add tenant-scoped aggregate usage API for request counts, operation split, character totals, and average latency\n- [ ] Configurable plan tiers, quota reporting, and dashboard usage views
- [ ] Tenant isolation tests for every future customer-owned resource
- [ ] Key rotation overlap and automated expiry workflows

## Milestone 4 — Developer dashboard

- [x] Responsive dashboard shell and navigation
- [x] Honest disconnected-state and security setup checklist
- [x] Dashboard typecheck and production build added to CI
- [ ] Scanner playground connected to the API
- [x] Organization and API-key management UI
- [x] Connect BFF reads and mutations to dashboard forms with one-time key display
- [x] One-time API-key display in component memory with copy action and explicit dismissal
- [ ] Key rotation workflow and UX
- [ ] Scan metadata history without raw text
- [ ] Policy editor
- [ ] Usage and quota views

## Milestone 5 — Production hardening

- [ ] Threat-model review and independent security assessment
- [ ] Privacy-safe observability and audit retention policy
- [ ] Abuse controls, gateway limits, and distributed rate limiting
- [ ] Backup/restore and disaster recovery runbooks
- [ ] Production deployment with managed PostgreSQL and secrets management
- [ ] Security and dependency scanning in CI
- [ ] Load and resilience testing

## Later product capabilities

- [ ] Document processing
- [ ] Explicit AI provider adapters
- [ ] Encrypted, scoped, short-lived placeholder restoration
- [ ] Commercial edition and organization billing

## Current implementation checkpoint

The repository has a working best-effort inspection/anonymization API, Python and TypeScript SDKs, initial recognizers, synthetic evaluation, PostgreSQL models/migrations, database-backed scoped API authentication, bootstrap administrative endpoints, a Redis-backed shared sliding-window limiter, and the first responsive dashboard shell.

The organization dashboard UI, protected audit activity page, and server-side BFF routes are implemented, but they are not yet configured or integration-tested against a live FastAPI service or shared database. Better Auth server configuration, a sign-in route/page, the Admin plugin with explicit operator roles, a tested server-side role policy, session protection for the dashboard overview, and initial origin-checked BFF routes for organization and API-key management are implemented in code. Unit tests cover the shared BFF authorization boundary, role allowlists, rejected cross-origin mutations, no-store behavior, and bounded JSON parsing. API security tests verify sliding-window enforcement, independent client buckets, the HTTP 429/Retry-After response, and fail-closed behavior when the configured Redis store is unavailable. Redis integration tests exercise shared counters across separate limiter instances, identity isolation, and hashed Redis key names. When DATASHIELD_REDIS_URL is configured, the API uses an atomic Lua-backed Redis sorted-set window with expiry; without it, the in-memory limiter remains for local development only. The BFF reads request bodies incrementally and stops once the 8 KB limit is exceeded, including requests without a Content-Length header; a regression test covers chunked oversized input. Route-handler tests now exercise owner/admin/viewer permission boundaries, unauthenticated denial, cross-origin rejection, invalid identifiers, metadata allowlisting, API-key creation disclosure, and revocation. A separate authorization unit test verifies that a session no longer returned by Better Auth is denied on the next request. Route-level tests verify that this denial stops both a protected organization read and an API-key revocation before the upstream API is called. A pure operator-invariant policy and unit tests now define the rule that the final active owner cannot be demoted or deleted; this policy is not yet wired into a database transaction or operator-management endpoint. These tests mock the Better Auth session result; end-to-end revocation against real Better Auth sessions and PostgreSQL remains pending. A PostgreSQL-backed API integration test now runs after the real Alembic migrations in CI and exercises tenant credential persistence, scope enforcement, organization suspension, revocation, and audit persistence. These checks are an initial regression suite, not a complete multi-tenant data-access suite; future customer-owned resources still need explicit cross-tenant tests, and live dashboard-to-FastAPI end-to-end testing remains pending. A live integration test starts a disposable FastAPI process and exercises the dashboard BFF through real HTTP requests against the CI PostgreSQL database, covering organization creation, key issuance, metadata reads, and revocation; this test passed in CI run #240. End-to-end Better Auth cookie-session revocation remains pending: an initial adapter-created session was rejected at the signed-cookie boundary, so the test was removed rather than weakening cookie verification. The next attempt must obtain a valid signed session cookie through Better Auth's supported API and prove immediate denial after database revocation. The Better Auth schema is validated against a disposable PostgreSQL service in CI but has not been applied to a shared or production database; no first owner has been provisioned, and operator invitations and per-organization operator membership remain pending. The dashboard intentionally shows no fabricated metrics. It is still an early-stage development project: it has not been deployed as a production service, has not undergone an independent security audit, and Redis-backed rate limiting is implemented and covered by Redis CI integration tests. Initial organization-wide quotas are enforced across distinct API keys and have unit/integration coverage. Privacy-safe usage events now record only organization/key identifiers, operation, input character count, duration, and timestamp; the administrative aggregate endpoint reports counts and latency without storing submitted text or detection results. Configurable plan tiers, dashboard usage views, production Redis provisioning, gateway abuse controls, and operational resilience testing remain pending. Detection coverage remains incomplete.


### Operator mutation safety update (2026-12-18)

Better Auth v1.7.30 Admin plugin source was inspected. Its `setRole`, `banUser`, and `removeUser` handlers perform multiple `internalAdapter` operations without exposing one route-wide transaction boundary around the owner-count check and mutation. Therefore, DataShield now grants no dashboard role the built-in Better Auth user/session administration permissions. Tests assert that role changes, bans, user deletion, and session revocation are denied for owner/admin/viewer. This is a defensive lock-down, not the final transactional feature. Operator role management remains disabled until a PostgreSQL-backed atomic design and concurrency tests are proven.
