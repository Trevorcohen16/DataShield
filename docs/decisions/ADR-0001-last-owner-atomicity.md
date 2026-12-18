# ADR-0001: Enforce the last active owner invariant atomically

- Status: Accepted design constraint; implementation deferred
- Date: 2026-12-18
- Scope: DataShield dashboard operator identity

## Context

DataShield uses Better Auth's Admin plugin with custom `owner`, `admin`, and `viewer` roles. The repository has a pure `canChangeOperatorRole` policy and unit tests, but no operator-management route.

The system must never allow a role change, ban, or deletion to leave the operator realm without an active owner. This must remain true when two administrators make conflicting changes concurrently, not merely when requests are handled one at a time.

Better Auth exposes supported server-side role-management operations and database hooks. A before hook can reject a write, but the documented hook contract does not itself guarantee that an application-level owner count and the subsequent Better Auth write share one serialized database transaction. A count-then-call sequence is therefore not an acceptable concurrency control.

## Decision

Do not implement operator role changes, bans, or deletion using a preflight owner count followed by `auth.api.setRole`, `auth.api.banUser`, or another independent Better Auth operation.

Before enabling these operations, select and prove one atomic enforcement strategy that:

1. Uses the actual Better Auth user schema and preserves Better Auth's supported password, session, and lifecycle behavior.
2. Serializes all owner-affecting mutations in the same database consistency boundary.
3. Counts active owners after acquiring that serialization boundary.
4. Treats owner role changes, user bans/unbans, and user deletion as owner-affecting operations.
5. Handles Better Auth's comma-separated multi-role representation correctly.
6. Fails closed if the guard cannot be evaluated.
7. Writes an audit event in the same transaction as the successful mutation.
8. Has concurrency tests against PostgreSQL, not only mocked unit tests.

The existing `canChangeOperatorRole` helper remains a useful pure policy function, but it is not a security boundary and must not be described as enforcement.

## Required verification before implementation

- Inspect the exact Better Auth 1.7.30 adapter and Admin plugin write paths.
- Establish whether the selected adapter/API supports a transaction callback or transaction-scoped connection around the complete mutation.
- Verify the behavior for role arrays, banned users, expired bans, deletion, and user updates.
- Build integration tests that race two independent database connections attempting to demote/delete/ban separate final owners.
- Verify that a failed mutation leaves both the user record and audit history unchanged.

## Consequences

- Operator role management remains disabled until the atomic invariant is proven.
- The first-owner bootstrap remains a controlled, one-time operational action after the reviewed Better Auth schema migration.
- A database trigger or hook must not be added merely because it appears to solve the sequential case; its behavior under PostgreSQL concurrency and Better Auth transactions must be demonstrated.
- The next implementation step is a small adapter-level proof of concept and concurrency test, followed by the production route only if the proof passes.

## References

- Better Auth Admin plugin: https://better-auth.com/docs/plugins/admin
- Better Auth database hooks: https://better-auth.com/docs/concepts/database
- Better Auth CLI: https://better-auth.com/docs/concepts/cli
