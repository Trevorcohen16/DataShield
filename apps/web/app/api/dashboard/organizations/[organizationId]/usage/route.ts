import { requireDashboardRole } from "@/lib/authorization";
import { callDataShieldAdminAPI } from "@/lib/dashboard-api";
import { isUUID, sanitizeUsageSummaryResponse } from "@/lib/dashboard-inputs";
import { dashboardJson } from "@/lib/dashboard-route";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(
  request: Request,
  context: { params: Promise<{ organizationId: string }> },
) {
  const access = await requireDashboardRole(["owner", "admin", "viewer"]);
  if (!access.ok) {
    return dashboardJson(
      { error: access.status === 401 ? "Authentication required." : "Insufficient permissions." },
      access.status,
    );
  }

  const { organizationId } = await context.params;
  if (!isUUID(organizationId)) {
    return dashboardJson({ error: "Organization identifier is invalid." }, 400);
  }

  const incoming = new URL(request.url);
  const query = new URLSearchParams();
  for (const key of ["period_start", "period_end"] as const) {
    const value = incoming.searchParams.get(key);
    if (value === null) continue;
    if (!Number.isFinite(Date.parse(value))) {
      return dashboardJson({ error: `${key} must be a valid ISO date.` }, 400);
    }
    query.set(key, new Date(value).toISOString());
  }

  const start = query.get("period_start");
  const end = query.get("period_end");
  if (start && end && Date.parse(start) > Date.parse(end)) {
    return dashboardJson({ error: "period_start must not exceed period_end." }, 400);
  }

  const suffix = query.size ? `?${query.toString()}` : "";
  const result = await callDataShieldAdminAPI(
    `/api/v1/admin/organizations/${organizationId}/usage${suffix}`,
    "GET",
  );
  if (!result.ok) return dashboardJson({ error: result.error }, result.status);
  const safeData = sanitizeUsageSummaryResponse(result.data, organizationId);
  if (!safeData) {
    return dashboardJson({ error: "The DataShield API returned an invalid usage summary." }, 502);
  }
  return dashboardJson(safeData);
}
