import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { requireDashboardRole } = vi.hoisted(() => ({
  requireDashboardRole: vi.fn(),
}));

vi.mock("@/lib/authorization", () => ({
  requireDashboardRole,
}));

import {
  authorizeDashboardMutation,
  dashboardJson,
  readDashboardJson,
} from "./dashboard-route";

describe("dashboard route security helpers", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  beforeEach(() => {
    vi.clearAllMocks();
    process.env.BETTER_AUTH_URL = "https://dashboard.example.com";
    vi.stubEnv("NODE_ENV", "test");
    requireDashboardRole.mockResolvedValue({
      ok: true,
      role: "owner",
      session: { user: { id: "operator-1", role: "owner" } },
    });
  });

  it("rejects missing and cross-origin mutation requests before session access", async () => {
    const missing = await authorizeDashboardMutation(
      new Request("https://dashboard.example.com/api/dashboard/organizations", {
        method: "POST",
      }),
      ["owner"],
    );
    const hostile = await authorizeDashboardMutation(
      new Request("https://dashboard.example.com/api/dashboard/organizations", {
        method: "POST",
        headers: { origin: "https://attacker.example" },
      }),
      ["owner"],
    );

    expect(missing.ok).toBe(false);
    expect(hostile.ok).toBe(false);
    if (!missing.ok) expect(missing.response.status).toBe(403);
    if (!hostile.ok) expect(hostile.response.status).toBe(403);
    expect(requireDashboardRole).not.toHaveBeenCalled();
  });

  it("requires an authorized session after validating the origin", async () => {
    requireDashboardRole.mockResolvedValueOnce({ ok: false, status: 401 });

    const result = await authorizeDashboardMutation(
      new Request("https://dashboard.example.com/api/dashboard/organizations", {
        method: "POST",
        headers: { origin: "https://dashboard.example.com" },
      }),
      ["owner"],
    );

    expect(requireDashboardRole).toHaveBeenCalledWith(["owner"]);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.response.status).toBe(401);
  });

  it("preserves the role allowlist passed to the authorization boundary", async () => {
    await authorizeDashboardMutation(
      new Request("https://dashboard.example.com/api/dashboard/keys/key-id", {
        method: "DELETE",
        headers: { origin: "https://dashboard.example.com" },
      }),
      ["owner", "admin"],
    );

    expect(requireDashboardRole).toHaveBeenCalledWith(["owner", "admin"]);
  });

  it("fails closed when the production origin is missing or malformed", async () => {
    vi.stubEnv("NODE_ENV", "production");
    delete process.env.BETTER_AUTH_URL;

    const missing = await authorizeDashboardMutation(
      new Request("https://dashboard.example.com/api/dashboard/organizations", {
        method: "POST",
        headers: { origin: "https://dashboard.example.com" },
      }),
      ["owner"],
    );
    expect(missing.ok).toBe(false);
    if (!missing.ok) expect(missing.response.status).toBe(503);

    process.env.BETTER_AUTH_URL = "not-a-url";
    const malformed = await authorizeDashboardMutation(
      new Request("https://dashboard.example.com/api/dashboard/organizations", {
        method: "POST",
        headers: { origin: "https://dashboard.example.com" },
      }),
      ["owner"],
    );
    expect(malformed.ok).toBe(false);
    if (!malformed.ok) expect(malformed.response.status).toBe(503);
    expect(requireDashboardRole).not.toHaveBeenCalled();
  });

  it("marks JSON responses as non-cacheable", async () => {
    const response = dashboardJson({ ok: true });
    expect(response.headers.get("cache-control")).toBe("no-store, max-age=0");
    expect(response.headers.get("pragma")).toBe("no-cache");
    expect(await response.json()).toEqual({ ok: true });
  });

  it("rejects oversized, malformed, and non-object request bodies", async () => {
    const oversized = new Request("https://dashboard.example.com", {
      method: "POST",
      headers: { "content-length": "9000" },
      body: JSON.stringify({ value: "x" }),
    });
    const chunkedOversized = new Request("https://dashboard.example.com", {
      method: "POST",
      body: JSON.stringify({ value: "x".repeat(9_000) }),
    });
    const malformedLength = new Request("https://dashboard.example.com", {
      method: "POST",
      headers: { "content-length": "not-a-number" },
      body: JSON.stringify({ value: "safe" }),
    });
    const malformed = new Request("https://dashboard.example.com", {
      method: "POST",
      body: "{",
    });
    const array = new Request("https://dashboard.example.com", {
      method: "POST",
      body: "[]",
    });

    expect(await readDashboardJson(oversized)).toBeNull();
    expect(await readDashboardJson(chunkedOversized)).toBeNull();
    expect(await readDashboardJson(malformedLength)).toBeNull();
    expect(await readDashboardJson(malformed)).toBeNull();
    expect(await readDashboardJson(array)).toBeNull();
  });

  it("parses a bounded JSON object", async () => {
    const request = new Request("https://dashboard.example.com", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "Example" }),
    });

    expect(await readDashboardJson(request)).toEqual({ name: "Example" });
  });
});
