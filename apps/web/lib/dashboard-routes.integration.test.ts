import { beforeEach, describe, expect, it, vi } from "vitest";

const { requireDashboardRole, callDataShieldAdminAPI } = vi.hoisted(() => ({
  requireDashboardRole: vi.fn(),
  callDataShieldAdminAPI: vi.fn(),
}));

vi.mock("@/lib/authorization", () => ({ requireDashboardRole }));
vi.mock("@/lib/dashboard-api", () => ({ callDataShieldAdminAPI }));

import { GET as getOrganizations, POST as createOrganization } from "@/app/api/dashboard/organizations/route";
import {
  GET as getKeys,
  POST as createKey,
} from "@/app/api/dashboard/organizations/[organizationId]/keys/route";
import { DELETE as revokeKey } from "@/app/api/dashboard/keys/[keyId]/route";
import { GET as getOrganizationUsage } from "@/app/api/dashboard/organizations/[organizationId]/usage/route";

const organizationId = "123e4567-e89b-42d3-a456-426614174000";
const keyId = "123e4567-e89b-42d3-a456-426614174001";
const now = "2026-12-17T00:00:00.000Z";

function session(role: "owner" | "admin" | "viewer") {
  return {
    ok: true,
    role,
    session: { user: { id: "operator-1", role } },
  };
}

function mutationRequest(path: string, method: "POST" | "DELETE", body?: unknown) {
  return new Request(`https://dashboard.example.com${path}`, {
    method,
    headers: {
      origin: "https://dashboard.example.com",
      ...(body ? { "content-type": "application/json" } : {}),
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
}

describe("dashboard BFF route integration boundaries", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    process.env.BETTER_AUTH_URL = "https://dashboard.example.com";
    requireDashboardRole.mockImplementation(async (allowed: readonly string[]) => {
      const role = "owner";
      return allowed.includes(role) ? session(role) : { ok: false, status: 403 };
    });
  });

  it("returns 401 for unauthenticated organization reads without calling the upstream API", async () => {
    requireDashboardRole.mockResolvedValueOnce({ ok: false, status: 401 });
    const response = await getOrganizations();
    expect(response.status).toBe(401);
    expect(callDataShieldAdminAPI).not.toHaveBeenCalled();
    expect(response.headers.get("cache-control")).toContain("no-store");
  });

  it("denies a protected route after the current session has been revoked", async () => {
    requireDashboardRole
      .mockResolvedValueOnce(session("owner"))
      .mockResolvedValueOnce({ ok: false, status: 401 });
    callDataShieldAdminAPI.mockResolvedValueOnce({
      ok: true,
      status: 200,
      data: [],
    });

    const firstResponse = await getOrganizations();
    expect(firstResponse.status).toBe(200);
    expect(callDataShieldAdminAPI).toHaveBeenCalledTimes(1);

    callDataShieldAdminAPI.mockClear();
    const afterRevocation = await getOrganizations();

    expect(afterRevocation.status).toBe(401);
    expect(await afterRevocation.json()).toEqual({
      error: "Authentication required.",
    });
    expect(afterRevocation.headers.get("cache-control")).toContain("no-store");
    expect(callDataShieldAdminAPI).not.toHaveBeenCalled();
    expect(requireDashboardRole).toHaveBeenCalledTimes(2);
  });

  it("allows viewer organization reads and returns only safe metadata", async () => {
    requireDashboardRole.mockResolvedValueOnce(session("viewer"));
    callDataShieldAdminAPI.mockResolvedValueOnce({
      ok: true,
      status: 200,
      data: [{
        id: organizationId,
        name: "Example",
        slug: "example",
        status: "active",
        created_at: now,
        internal_secret: "must-not-leak",
      }],
    });

    const response = await getOrganizations();
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual([{
      id: organizationId,
      name: "Example",
      slug: "example",
      status: "active",
      created_at: now,
    }]);
    expect(response.headers.get("cache-control")).toContain("no-store");
  });

  it("prevents admins from creating organizations", async () => {
    requireDashboardRole.mockImplementationOnce(async () => ({ ok: false, status: 403 }));
    const response = await createOrganization(
      mutationRequest("/api/dashboard/organizations", "POST", {
        name: "Example",
        slug: "example",
      }),
    );
    expect(response.status).toBe(403);
    expect(requireDashboardRole).toHaveBeenCalledWith(["owner"]);
    expect(callDataShieldAdminAPI).not.toHaveBeenCalled();
  });

  it("allows owners to create organizations after origin and input validation", async () => {
    callDataShieldAdminAPI.mockResolvedValueOnce({
      ok: true,
      status: 201,
      data: {
        id: organizationId,
        name: "Example",
        slug: "example",
        status: "active",
        created_at: now,
      },
    });
    const response = await createOrganization(
      mutationRequest("/api/dashboard/organizations", "POST", {
        name: " Example ",
        slug: "example",
      }),
    );
    expect(response.status).toBe(201);
    expect(callDataShieldAdminAPI).toHaveBeenCalledWith(
      "/api/v1/admin/organizations",
      "POST",
      { name: "Example", slug: "example" },
    );
  });

  it("allows viewers to read API-key metadata but never returns a raw key", async () => {
    requireDashboardRole.mockResolvedValueOnce(session("viewer"));
    callDataShieldAdminAPI.mockResolvedValueOnce({
      ok: true,
      status: 200,
      data: [{
        id: keyId,
        name: "Read only",
        key_prefix: "ds_test",
        scopes: ["inspect"],
        is_active: true,
        created_at: now,
        expires_at: null,
        last_used_at: null,
        revoked_at: null,
        api_key: "must-not-leak",
      }],
    });

    const response = await getKeys(
      new Request("https://dashboard.example.com"),
      { params: Promise.resolve({ organizationId }) },
    );
    expect(response.status).toBe(200);
    const body = await response.text();
    expect(body).not.toContain("must-not-leak");
    expect(body).not.toContain("api_key");
  });

  it("returns a newly issued API key only in the explicit create response", async () => {
    const rawKey = "ds_live_one_time_secret";
    callDataShieldAdminAPI.mockResolvedValueOnce({
      ok: true,
      status: 201,
      data: {
        id: keyId,
        name: "Integration",
        key_prefix: "ds_live",
        api_key: rawKey,
        scopes: ["inspect"],
        created_at: now,
        expires_at: null,
        warning: "Store this key securely.",
        key_hash: "must-not-leak",
      },
    });

    const response = await createKey(
      mutationRequest(`/api/dashboard/organizations/${organizationId}/keys`, "POST", {
        name: "Integration",
        scopes: ["inspect"],
      }),
      { params: Promise.resolve({ organizationId }) },
    );
    expect(response.status).toBe(201);
    const body = await response.text();
    expect(body).toContain(rawKey);
    expect(body).not.toContain("key_hash");
    expect(response.headers.get("cache-control")).toContain("no-store");
  });

  it("allows admins to revoke keys but validates the key identifier", async () => {
    requireDashboardRole.mockResolvedValueOnce(session("admin"));
    callDataShieldAdminAPI.mockResolvedValueOnce({
      ok: true,
      status: 200,
      data: { id: keyId, revoked: true, key_hash: "must-not-leak" },
    });

    const response = await revokeKey(
      mutationRequest(`/api/dashboard/keys/${keyId}`, "DELETE"),
      { params: Promise.resolve({ keyId }) },
    );
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ id: keyId, revoked: true });
    expect(callDataShieldAdminAPI).toHaveBeenCalledWith(
      `/api/v1/admin/keys/${keyId}`,
      "DELETE",
    );
  });

  it("does not revoke a key when the operator session has been revoked", async () => {
    requireDashboardRole.mockResolvedValueOnce({ ok: false, status: 401 });

    const response = await revokeKey(
      mutationRequest(`/api/dashboard/keys/${keyId}`, "DELETE"),
      { params: Promise.resolve({ keyId }) },
    );

    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({
      error: "Authentication required.",
    });
    expect(response.headers.get("cache-control")).toContain("no-store");
    expect(callDataShieldAdminAPI).not.toHaveBeenCalled();
  });

  it("rejects cross-origin key mutations before authentication or upstream access", async () => {
    const request = new Request(
      `https://dashboard.example.com/api/dashboard/keys/${keyId}`,
      { method: "DELETE", headers: { origin: "https://attacker.example" } },
    );
    const response = await revokeKey(request, {
      params: Promise.resolve({ keyId }),
    });
    expect(response.status).toBe(403);
    expect(requireDashboardRole).not.toHaveBeenCalled();
    expect(callDataShieldAdminAPI).not.toHaveBeenCalled();
  });

  it("requires an authenticated dashboard role for usage reads", async () => {
    requireDashboardRole.mockResolvedValueOnce({ ok: false, status: 401 });
    const response = await getOrganizationUsage(
      new Request("https://dashboard.example.com"),
      { params: Promise.resolve({ organizationId }) },
    );
    expect(response.status).toBe(401);
    expect(callDataShieldAdminAPI).not.toHaveBeenCalled();
  });

  it("allows viewer usage reads and requests only the selected organization", async () => {
    requireDashboardRole.mockResolvedValueOnce(session("viewer"));
    callDataShieldAdminAPI.mockResolvedValueOnce({
      ok: true,
      status: 200,
      data: {
        organization_id: organizationId,
        total_requests: 3,
        inspect_requests: 2,
        anonymize_requests: 1,
        inspected_characters: 420,
        average_duration_ms: 4.5,
        period_start: null,
        period_end: null,
        raw_prompt: "must-not-leak",
      },
    });
    const response = await getOrganizationUsage(
      new Request("https://dashboard.example.com"),
      { params: Promise.resolve({ organizationId }) },
    );
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      organization_id: organizationId,
      total_requests: 3,
      inspect_requests: 2,
      anonymize_requests: 1,
      inspected_characters: 420,
      average_duration_ms: 4.5,
      period_start: null,
      period_end: null,
    });
    expect(callDataShieldAdminAPI).toHaveBeenCalledWith(
      `/api/v1/admin/organizations/${organizationId}/usage`,
      "GET",
    );
  });

  it("rejects malformed organization identifiers before upstream access", async () => {
    const response = await getOrganizationUsage(
      new Request("https://dashboard.example.com"),
      { params: Promise.resolve({ organizationId: "../../admin" }) },
    );
    expect(response.status).toBe(400);
    expect(callDataShieldAdminAPI).not.toHaveBeenCalled();
  });

  it("rejects invalid and reversed usage date filters", async () => {
    const invalid = await getOrganizationUsage(
      new Request("https://dashboard.example.com?period_start=not-a-date"),
      { params: Promise.resolve({ organizationId }) },
    );
    expect(invalid.status).toBe(400);

    const reversed = await getOrganizationUsage(
      new Request("https://dashboard.example.com?period_start=2026-12-20T00%3A00%3A00Z&period_end=2026-12-01T00%3A00%3A00Z"),
      { params: Promise.resolve({ organizationId }) },
    );
    expect(reversed.status).toBe(400);
    expect(callDataShieldAdminAPI).not.toHaveBeenCalled();
  });

  it("propagates upstream usage errors without fabricating data", async () => {
    callDataShieldAdminAPI.mockResolvedValueOnce({
      ok: false,
      status: 503,
      error: "DataShield API is unavailable.",
    });
    const response = await getOrganizationUsage(
      new Request("https://dashboard.example.com"),
      { params: Promise.resolve({ organizationId }) },
    );
    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({ error: "DataShield API is unavailable." });
  });

  it("rejects usage summaries for another organization or with invalid metrics", async () => {
    callDataShieldAdminAPI.mockResolvedValueOnce({
      ok: true,
      status: 200,
      data: {
        organization_id: keyId,
        total_requests: 1,
        inspect_requests: 1,
        anonymize_requests: 0,
        inspected_characters: 10,
        average_duration_ms: 1,
        period_start: null,
        period_end: null,
      },
    });
    const foreign = await getOrganizationUsage(
      new Request("https://dashboard.example.com"),
      { params: Promise.resolve({ organizationId }) },
    );
    expect(foreign.status).toBe(502);

    callDataShieldAdminAPI.mockResolvedValueOnce({
      ok: true,
      status: 200,
      data: {
        organization_id: organizationId,
        total_requests: 2,
        inspect_requests: 1,
        anonymize_requests: 0,
        inspected_characters: 10,
        average_duration_ms: 1,
        period_start: null,
        period_end: null,
      },
    });
    const inconsistent = await getOrganizationUsage(
      new Request("https://dashboard.example.com"),
      { params: Promise.resolve({ organizationId }) },
    );
    expect(inconsistent.status).toBe(502);
  });
});
