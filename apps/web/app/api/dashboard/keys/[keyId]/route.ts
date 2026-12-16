import { NextResponse } from "next/server";
import { callDataShieldAdminAPI } from "@/lib/dashboard-api";
import { isUUID } from "@/lib/dashboard-inputs";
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
  return dashboardJson(result.data, result.status);
}
