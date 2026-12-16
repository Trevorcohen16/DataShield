import { beforeEach, describe, expect, it, vi } from "vitest";

const { requireDashboardRole, callDataShieldAdminAPI, roleState } = vi.hoisted(() => ({
  requireDashboardRole: vi.fn(),
  callDataShieldAdminAPI: vi.fn(),
  roleState: { role: "owner" as "owner" | "admin" | "viewer" },
}));

vi.mock("@/lib/authorization", () => ({ requireDashboardRole }));
vi.mock("@/lib/dashboard-api", () => ({ callDataShieldAdminAPI }));

import { GET as getOrganizations, POST as createOrganization } from "@/app/api/dashboard/organizations/route";
import {
  GET as getKeys,
  POST as createKey,
} from "@/app/api/dashboard/organizations/[organizationId]/keys/route";
import { DELETE as revokeKey } from "@/app/api/dashboard/keys/[keyId]/route";

const ORG_ID = "123e4567-e89b-42d3-a456-426614174000";
const KEY_ID = "123e4567-e89b-42d3-a456-426614174001";
const CREATED_AT = "2026-12-16T10:00:00.000Z";
const RAW_KEY = "ds_live_never-leak-this-secret";

function request(path: string, method: string, body?: unknown, origin = "https://dashboard.example.com") {
  return new Request(`https://dashboard.example.com${path}`, {
    method,
    headers: {
      origin,
      ...(body === undefined ? {} : { "content-type": "application/json" }),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
}

function organization() {
  return { id: ORG_ID, name: "Acme", slug: "acme", status: "active", created_at: CREATED_AT };
}

function createdKey() {
  return {
    id: KEY_ID,
    name: "Production",
    key_prefix: "ds_live_abc",
    api_key: RAW_KEY,
    scopes: ["inspect"],
    created_at: CREATED_AT,
    expires_at: null,
    warning: "Copy this key now.",
    internal_secret: "must-not-escape",
  };
}

describe("dashboard BFF route integration security", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.stubEnv("BETTER_AUTH_URL", "https://dashboard.example.com");
    vi.stubEnv("NODE_ENV", "test");
    roleState.role = "owner";
    requireDashboardRole.mockImplementation(async (allowedRoles: readonly string[]) =>
      allowedRoles.includes(roleState.role)
        ? { ok: true, role: roleState.role, session: { user: { id: "operator-1" } } }
        : { ok: false, status: 403 },
    );
    callDataShieldAdminAPI.mockResolvedValue({ ok: true, status: 200, data: [] });
  });

  it("returns 401 for unauthenticated reads and blocks subsequent access after session revocation", async () => {
    requireDashboardRole.mockResolvedValue({ ok: false, status: 401 });
    const first = await getOrganizations();
    expect(first.status).toBe(401);
    expect(callDataShieldAdminAPI).not.toHaveBeenCalled();

    requireDashboardRole.mockResolvedValueOnce({ ok: true, role: "owner" }).mockResolvedValueOnce({ ok: false, status: 401 });
    await getOrganizations();
    const afterRevocation = await getOrganizations();
    expect(afterRevocation.status).toBe(401);
  });

  it("allows viewers to read metadata but prevents all mutations", async () => {
    roleState.role = "viewer";
    const readOrganizations = await getOrganizations();
    const readKeys = await getKeys(
      request(`/api/dashboard/organizations/${ORG_ID}/keys`, "GET"),
      { params: Promise.resolve({ organizationId: ORG_ID }) },
    );
    expect(readOrganizations.status).toBe(200);
    expect(readKeys.status).toBe(200);

    const createOrg = await createOrganization(request("/api/dashboard/organizations", "POST", { name: "Acme", slug: "acme" }));
    const create = await createKey(
      request(`/api/dashboard/organizations/${ORG_ID}/keys`, "POST", { name: "Read", scopes: ["inspect"] }),
      { params: Promise.resolve({ organizationId: ORG_ID }) },
    );
    const revoke = await revokeKey(
      request(`/api/dashboard/keys/${KEY_ID}`, "DELETE"),
      { params: Promise.resolve({ keyId: KEY_ID }) },
    );
    expect([createOrg.status, create.status, revoke.status]).toEqual([403, 403, 403]);
  });

  it("allows admins to issue and revoke keys but not create organizations", async () => {
    roleState.role = "admin";
    callDataShieldAdminAPI
      .mockResolvedValueOnce({ ok: true, status: 201, data: createdKey() })
      .mockResolvedValueOnce({ ok: true, status: 200, data: { id: KEY_ID, revoked: true } });

    const org = await createOrganization(request("/api/dashboard/organizations", "POST", { name: "Acme", slug: "acme" }));
    const key = await createKey(
      request(`/api/dashboard/organizations/${ORG_ID}/keys`, "POST", { name: "Production", scopes: ["inspect"] }),
      { params: Promise.resolve({ organizationId: ORG_ID }) },
    );
    const revoked = await revokeKey(
      request(`/api/dashboard/keys/${KEY_ID}`, "DELETE"),
      { params: Promise.resolve({ keyId: KEY_ID }) },
    );

    expect(org.status).toBe(403);
    expect(key.status).toBe(201);
    expect(revoked.status).toBe(200);
    expect(callDataShieldAdminAPI).toHaveBeenCalledWith(
      `/api/v1/admin/organizations/${ORG_ID}/keys`,
      "POST",
      { name: "Production", scopes: ["inspect"] },
    );
  });

  it("allows owners to create organizations and manage keys", async () => {
    roleState.role = "owner";
    callDataShieldAdminAPI
      .mockResolvedValueOnce({ ok: true, status: 201, data: organization() })
      .mockResolvedValueOnce({ ok: true, status: 201, data: createdKey() })
      .mockResolvedValueOnce({ ok: true, status: 200, data: { id: KEY_ID, revoked: true } });

    const org = await createOrganization(request("/api/dashboard/organizations", "POST", { name: " Acme ", slug: "acme" }));
    const key = await createKey(
      request(`/api/dashboard/organizations/${ORG_ID}/keys`, "POST", { name: "Production", scopes: ["inspect"] }),
      { params: Promise.resolve({ organizationId: ORG_ID }) },
    );
    const revoked = await revokeKey(
      request(`/api/dashboard/keys/${KEY_ID}`, "DELETE"),
      { params: Promise.resolve({ keyId: KEY_ID }) },
    );

    expect(org.status).toBe(201);
    expect(key.status).toBe(201);
    expect(revoked.status).toBe(200);
    expect(await org.json()).toMatchObject({ id: ORG_ID, slug: "acme" });
  });

  it("rejects cross-origin mutations before checking the session or calling upstream", async () => {
    const response = await createOrganization(
      request("/api/dashboard/organizations", "POST", { name: "Acme", slug: "acme" }, "https://attacker.example"),
    );
    expect(response.status).toBe(403);
    expect(requireDashboardRole).not.toHaveBeenCalled();
    expect(callDataShieldAdminAPI).not.toHaveBeenCalled();
  });

  it("returns the raw API key only in the create response and strips extra upstream fields", async () => {
    roleState.role = "admin";
    callDataShieldAdminAPI.mockResolvedValue({ ok: true, status: 201, data: createdKey() });

    const created = await createKey(
      request(`/api/dashboard/organizations/${ORG_ID}/keys`, "POST", { name: "Production", scopes: ["inspect"] }),
      { params: Promise.resolve({ organizationId: ORG_ID }) },
    );
    const createdBody = await created.json();
    expect(created.headers.get("cache-control")).toContain("no-store");
    expect(createdBody.api_key).toBe(RAW_KEY);
    expect(createdBody.internal_secret).toBeUndefined();

    callDataShieldAdminAPI.mockResolvedValue({
      ok: true,
      status: 200,
      data: [{
        id: KEY_ID,
        name: "Production",
        key_prefix: "ds_live_abc",
        scopes: ["inspect"],
        is_active: true,
        created_at: CREATED_AT,
        expires_at: null,
        last_used_at: null,
        revoked_at: null,
        api_key: RAW_KEY,
      }],
    });
    const listed = await getKeys(
      request(`/api/dashboard/organizations/${ORG_ID}/keys`, "GET"),
      { params: Promise.resolve({ organizationId: ORG_ID }) },
    );
    const listedBody = await listed.json();
    expect(listed.headers.get("cache-control")).toContain("no-store");
    expect(JSON.stringify(listedBody)).not.toContain(RAW_KEY);
    expect(JSON.stringify(listedBody)).not.toContain("api_key");
  });
});
