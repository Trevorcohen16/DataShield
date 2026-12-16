import { NextResponse } from "next/server";
import { callDataShieldAdminAPI } from "@/lib/dashboard-api";
import {
  parseOrganizationInput,
  sanitizeOrganizationListResponse,
  sanitizeOrganizationResponse,
} from "@/lib/dashboard-inputs";
import {
  authorizeDashboardMutation,
  dashboardJson,
  readDashboardJson,
} from "@/lib/dashboard-route";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  const { requireDashboardRole } = await import("@/lib/authorization");
  const access = await requireDashboardRole(["owner", "admin", "viewer"]);
  if (!access.ok) {
    return dashboardJson(
      { error: access.status === 401 ? "Authentication required." : "Insufficient permissions." },
      access.status,
    );
  }

  const result = await callDataShieldAdminAPI("/api/v1/admin/organizations?limit=50&offset=0", "GET");
  if (!result.ok) return dashboardJson({ error: result.error }, result.status);
  const safeData = sanitizeOrganizationListResponse(result.data);
  if (!safeData) return dashboardJson({ error: "The DataShield API returned an invalid organization list." }, 502);
  return dashboardJson(safeData);
}

export async function POST(request: Request) {
  const authorization = await authorizeDashboardMutation(request, ["owner"]);
  if (!authorization.ok) return authorization.response;

  const body = await readDashboardJson(request);
  const input = parseOrganizationInput(body);
  if (!input) {
    return NextResponse.json(
      { error: "Provide a valid organization name and lowercase slug." },
      { status: 400, headers: { "Cache-Control": "no-store" } },
    );
  }

  const result = await callDataShieldAdminAPI("/api/v1/admin/organizations", "POST", input);
  if (!result.ok) return dashboardJson({ error: result.error }, result.status);
  const safeData = sanitizeOrganizationResponse(result.data);
  if (!safeData) return dashboardJson({ error: "The DataShield API returned an invalid organization response." }, 502);
  return dashboardJson(safeData, result.status);
}
