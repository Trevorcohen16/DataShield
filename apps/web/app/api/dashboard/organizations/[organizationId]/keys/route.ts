import { NextResponse } from "next/server";
import { callDataShieldAdminAPI } from "@/lib/dashboard-api";
import {
  isUUID,
  parseAPIKeyInput,
  sanitizeAPIKeyCreatedResponse,
} from "@/lib/dashboard-inputs";
import {
  authorizeDashboardMutation,
  dashboardJson,
  readDashboardJson,
} from "@/lib/dashboard-route";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(
  request: Request,
  context: { params: Promise<{ organizationId: string }> },
) {
  const authorization = await authorizeDashboardMutation(request, ["owner", "admin"]);
  if (!authorization.ok) return authorization.response;

  const { organizationId } = await context.params;
  if (!isUUID(organizationId)) {
    return NextResponse.json(
      { error: "Organization identifier is invalid." },
      { status: 400, headers: { "Cache-Control": "no-store" } },
    );
  }

  const body = await readDashboardJson(request);
  const input = parseAPIKeyInput(body);
  if (!input) {
    return NextResponse.json(
      { error: "Provide a valid key name, supported scopes, and optional expiry." },
      { status: 400, headers: { "Cache-Control": "no-store" } },
    );
  }

  const result = await callDataShieldAdminAPI(
    `/api/v1/admin/organizations/${organizationId}/keys`,
    "POST",
    input,
  );
  if (!result.ok) return dashboardJson({ error: result.error }, result.status);
  const safeData = sanitizeAPIKeyCreatedResponse(result.data);
  if (!safeData) return dashboardJson({ error: "The DataShield API returned an invalid key response." }, 502);

  // This response contains the raw API key. It is deliberately never cached.
  return dashboardJson(safeData, result.status);
}
