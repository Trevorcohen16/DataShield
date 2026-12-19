import { beforeAll, describe, expect, it, vi } from "vitest";

const requestHeaders = vi.hoisted(() => ({
  current: new Headers(),
}));

vi.mock("next/headers", () => ({
  headers: async () => requestHeaders.current,
}));

import { auth } from "@/lib/auth";
import { requireDashboardRole } from "@/lib/authorization";

describe("Better Auth session integration with PostgreSQL", () => {
  let context: Awaited<typeof auth.$context>;

  beforeAll(async () => {
    context = await auth.$context;
    await context.checkSchema();
  });

  it("authorizes a real database-backed session and denies it immediately after revocation", async () => {
    const suffix = crypto.randomUUID();
    const user = await context.internalAdapter.createUser(
      {
        name: "DataShield CI owner",
        email: `ci-owner-${suffix}@example.test`,
        emailVerified: true,
        role: "owner",
      },
      "admin" as never,
    );

    let sessionToken: string | undefined;
    try {
      const session = await context.internalAdapter.createSession(user.id);
      sessionToken = session.token;
      const cookieName = context.authCookies.sessionToken.name;
      requestHeaders.current = new Headers({
        cookie: `${cookieName}=${encodeURIComponent(session.token)}`,
        origin: context.baseURL,
      });

      const authenticated = await requireDashboardRole(["owner", "admin", "viewer"]);
      expect(authenticated).toMatchObject({
        ok: true,
        role: "owner",
        session: {
          user: {
            id: user.id,
            role: "owner",
          },
        },
      });

      await context.internalAdapter.deleteSession(session.token);

      const revoked = await requireDashboardRole(["owner", "admin", "viewer"]);
      expect(revoked).toEqual({ ok: false, status: 401 });
    } finally {
      if (sessionToken) {
        await context.internalAdapter.deleteSession(sessionToken).catch(() => undefined);
      }
      await context.internalAdapter.deleteUser(user.id);
      requestHeaders.current = new Headers();
    }
  });
});
