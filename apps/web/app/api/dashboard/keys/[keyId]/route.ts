import { NextResponse } from "next/server";
import { callDataShieldAdminAPI } from "@/lib/dashboard-api";
import {
  isUUID,
  sanitizeAPIKeyRevokedResponse,
} from "@/lib/dashboard-inputs";
import {
  authorizeDashboardMutation,
  dashboardJson,
} from "@/lib/dashboard-route";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function DELETE(
  request: Request,
  context: { params: Promise<{ keyId: string }> },
) {
  const authorization = await authorizeDashboardMutation(request, ["owner", "admin"]);
  if (!authorization.ok) return authorization.response;

  const { keyId } = await context.params;
  if (!isUUID(keyId)) {
    return NextResponse.json(
      { error: "API key identifier is invalid." },
      { status: 400, headers: { "Cache-Control": "no-store" } },
    );
  }

  const result = await callDataShieldAdminAPI(
    `/api/v1/admin/keys/${keyId}`,
    "DELETE",
  );
  if (!result.ok) return dashboardJson({ error: result.error }, result.status);
  const safeData = sanitizeAPIKeyRevokedResponse(result.data);
  if (!safeData) return dashboardJson({ error: "The DataShield API returned an invalid revocation response." }, 502);
  return dashboardJson(safeData, result.status);
}
