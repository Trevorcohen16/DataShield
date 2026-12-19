import { NextResponse } from "next/server";
import { requireDashboardRole } from "@/lib/authorization";
import { callDataShieldAdminAPI } from "@/lib/dashboard-api";
import { isUUID, sanitizeAuditEventListResponse } from "@/lib/dashboard-inputs";
import { dashboardJson } from "@/lib/dashboard-route";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const access = await requireDashboardRole(["owner", "admin", "viewer"]);
  if (!access.ok) {
    return dashboardJson(
      { error: access.status === 401 ? "Authentication required." : "Insufficient permissions." },
      access.status,
    );
  }

  const params = new URL(request.url).searchParams;
  const organizationId = params.get("organization_id");
  const action = params.get("action");
  const limitRaw = params.get("limit") ?? "50";
  const offsetRaw = params.get("offset") ?? "0";
  const limit = Number(limitRaw);
  const offset = Number(offsetRaw);

  if (
    (organizationId !== null && !isUUID(organizationId)) ||
    (action !== null && (action.length < 1 || action.length > 80)) ||
    !/^\d+$/.test(limitRaw) ||
    !Number.isInteger(limit) || limit < 1 || limit > 100 ||
    !/^\d+$/.test(offsetRaw) ||
    !Number.isInteger(offset) || offset < 0 || offset > 10_000
  ) {
    return dashboardJson({ error: "Audit filters or pagination values are invalid." }, 400);
  }

  const query = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (organizationId) query.set("organization_id", organizationId);
  if (action) query.set("action", action);

  const result = await callDataShieldAdminAPI(
    `/api/v1/admin/audit-events?${query.toString()}`,
    "GET",
  );
  if (!result.ok) return dashboardJson({ error: result.error }, result.status);
  const safeData = sanitizeAuditEventListResponse(result.data);
  if (!safeData) {
    return dashboardJson({ error: "The DataShield API returned invalid audit metadata." }, 502);
  }
  return NextResponse.json(safeData, {
    headers: { "Cache-Control": "no-store, max-age=0", Pragma: "no-cache" },
  });
}
