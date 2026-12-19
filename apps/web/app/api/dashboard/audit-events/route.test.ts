import { beforeEach, describe, expect, it, vi } from "vitest";

const { requireDashboardRole, callDataShieldAdminAPI } = vi.hoisted(() => ({
  requireDashboardRole: vi.fn(),
  callDataShieldAdminAPI: vi.fn(),
}));

vi.mock("@/lib/authorization", () => ({ requireDashboardRole }));
vi.mock("@/lib/dashboard-api", () => ({ callDataShieldAdminAPI }));

import { GET } from "@/app/api/dashboard/audit-events/route";

const organizationId = "123e4567-e89b-42d3-a456-426614174000";
const eventId = "123e4567-e89b-42d3-a456-426614174001";

function eventRecord() {
  return {
    id: eventId,
    organization_id: organizationId,
    actor_type: "bootstrap_admin_key",
    action: "api_key.created",
    resource_type: "api_key",
    resource_id: "123e4567-e89b-42d3-a456-426614174002",
    created_at: "2026-12-18T12:00:00Z",
    details: { api_key: "must-not-leak" },
  };
}

describe("audit activity BFF route", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    requireDashboardRole.mockResolvedValue({ ok: true, role: "viewer" });
  });

  it("requires an authenticated dashboard role", async () => {
    requireDashboardRole.mockResolvedValueOnce({ ok: false, status: 401 });
    const response = await GET(new Request("https://dashboard.example.com/api/dashboard/audit-events"));
    expect(response.status).toBe(401);
    expect(response.headers.get("cache-control")).toContain("no-store");
    expect(callDataShieldAdminAPI).not.toHaveBeenCalled();
  });

  it("returns allowlisted audit metadata and never forwards event details", async () => {
    callDataShieldAdminAPI.mockResolvedValueOnce({ ok: true, status: 200, data: [eventRecord()] });
    const response = await GET(new Request(
      `https://dashboard.example.com/api/dashboard/audit-events?organization_id=${organizationId}&action=api_key.created&limit=25&offset=0`,
    ));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual([{
      id: eventId,
      organization_id: organizationId,
      actor_type: "bootstrap_admin_key",
      action: "api_key.created",
      resource_type: "api_key",
      resource_id: "123e4567-e89b-42d3-a456-426614174002",
      created_at: "2026-12-18T12:00:00Z",
    }]);
    expect(response.headers.get("cache-control")).toContain("no-store");
    expect(callDataShieldAdminAPI).toHaveBeenCalledWith(
      `/api/v1/admin/audit-events?limit=25&offset=0&organization_id=${organizationId}&action=api_key.created`,
      "GET",
    );
  });

  it("rejects invalid filters and pagination before calling the upstream API", async () => {
    const response = await GET(new Request(
      "https://dashboard.example.com/api/dashboard/audit-events?organization_id=not-a-uuid&limit=500",
    ));
    expect(response.status).toBe(400);
    expect(callDataShieldAdminAPI).not.toHaveBeenCalled();
  });

  it("fails closed when upstream audit metadata is malformed", async () => {
    callDataShieldAdminAPI.mockResolvedValueOnce({ ok: true, status: 200, data: [{ id: "invalid" }] });
    const response = await GET(new Request("https://dashboard.example.com/api/dashboard/audit-events"));
    expect(response.status).toBe(502);
    expect(callDataShieldAdminAPI).toHaveBeenCalledTimes(1);
  });
});
