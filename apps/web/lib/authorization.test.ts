import { beforeEach, describe, expect, it, vi } from "vitest";

const { getSession, headers } = vi.hoisted(() => ({
  getSession: vi.fn(),
  headers: vi.fn(),
}));

vi.mock("next/headers", () => ({ headers }));
vi.mock("@/lib/auth", () => ({
  auth: { api: { getSession } },
}));

import { getDashboardSession, requireDashboardRole } from "./authorization";

describe("dashboard session authorization", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    headers.mockResolvedValue(new Headers({
      cookie: "better-auth.session_token=test-session",
    }));
  });

  it("reads the current session from Better Auth on every authorization check", async () => {
    getSession
      .mockResolvedValueOnce({
        user: { id: "operator-1", role: "owner" },
        session: { id: "session-1" },
      })
      .mockResolvedValueOnce(null);

    const first = await requireDashboardRole(["owner"]);
    const afterRevocation = await requireDashboardRole(["owner"]);

    expect(first).toMatchObject({ ok: true, role: "owner" });
    expect(afterRevocation).toEqual({ ok: false, status: 401 });
    expect(getSession).toHaveBeenCalledTimes(2);
    expect(headers).toHaveBeenCalledTimes(2);
  });

  it("denies a session whose current role is not allowed", async () => {
    getSession.mockResolvedValueOnce({
      user: { id: "operator-2", role: "viewer" },
      session: { id: "session-2" },
    });

    await expect(requireDashboardRole(["owner", "admin"])).resolves.toEqual({
      ok: false,
      status: 403,
    });
  });

  it("fails closed when the session contains an unknown role", async () => {
    getSession.mockResolvedValueOnce({
      user: { id: "operator-3", role: "superuser" },
      session: { id: "session-3" },
    });

    await expect(
      requireDashboardRole(["owner", "admin", "viewer"]),
    ).resolves.toEqual({ ok: false, status: 403 });
  });

  it("returns the current Better Auth session without caching it locally", async () => {
    const current = {
      user: { id: "operator-4", role: "admin" },
      session: { id: "session-4" },
    };
    getSession.mockResolvedValueOnce(current);

    await expect(getDashboardSession()).resolves.toBe(current);
    expect(getSession).toHaveBeenCalledWith({
      headers: expect.any(Headers),
    });
  });
});
