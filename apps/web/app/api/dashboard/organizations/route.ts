import { NextResponse } from "next/server";
import { callDataShieldAdminAPI } from "@/lib/dashboard-api";
import {
  parseOrganizationInput,
  sanitizeOrganizationResponse,
} from "@/lib/dashboard-inputs";
import {
  authorizeDashboardMutation,
  dashboardJson,
  readDashboardJson,
} from "@/lib/dashboard-route";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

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
