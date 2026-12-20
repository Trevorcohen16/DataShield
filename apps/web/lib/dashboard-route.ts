import { NextResponse } from "next/server";
import { requireDashboardRole, type DashboardRole } from "@/lib/authorization";
import {
  isSameOrigin,
  parseJsonObject,
} from "@/lib/dashboard-inputs";

export async function authorizeDashboardMutation(
  request: Request,
  allowedRoles: readonly DashboardRole[],
) {
  const configuredOrigin =
    process.env.BETTER_AUTH_URL ??
    (process.env.NODE_ENV === "production" ? "" : "http://localhost:3000");

  if (!configuredOrigin) {
    return {
      ok: false as const,
      response: NextResponse.json(
        { error: "Dashboard origin is not configured." },
        { status: 503, headers: { "Cache-Control": "no-store" } },
      ),
    };
  }

  let expectedOrigin: string;
  try {
    expectedOrigin = new URL(configuredOrigin).origin;
  } catch {
    return {
      ok: false as const,
      response: NextResponse.json(
        { error: "Dashboard origin configuration is invalid." },
        { status: 503, headers: { "Cache-Control": "no-store" } },
      ),
    };
  }

  if (!isSameOrigin(request.headers.get("origin"), expectedOrigin)) {
    return {
      ok: false as const,
      response: NextResponse.json(
        { error: "Request origin is not allowed." },
        { status: 403, headers: { "Cache-Control": "no-store" } },
      ),
    };
  }

  const access = await requireDashboardRole(allowedRoles);
  if (!access.ok) {
    return {
      ok: false as const,
      response: NextResponse.json(
        { error: access.status === 401 ? "Authentication required." : "Insufficient permissions." },
        { status: access.status, headers: { "Cache-Control": "no-store" } },
      ),
    };
  }

  return { ok: true as const, access };
}

const MAX_DASHBOARD_BODY_BYTES = 8_192;

export async function readDashboardJson(request: Request) {
  const rawContentLength = request.headers.get("content-length");
  if (rawContentLength !== null) {
    if (!/^\\d+$/.test(rawContentLength)) return null;
    if (Number(rawContentLength) > MAX_DASHBOARD_BODY_BYTES) return null;
  }

  if (!request.body) return null;

  const reader = request.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let bytesRead = 0;
  let text = "";

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;

      bytesRead += value.byteLength;
      if (bytesRead > MAX_DASHBOARD_BODY_BYTES) {
        await reader.cancel();
        return null;
      }

      text += decoder.decode(value, { stream: true });
    }

    text += decoder.decode();
    return parseJsonObject(text);
  } catch {
    await reader.cancel().catch(() => undefined);
    return null;
  } finally {
    reader.releaseLock();
  }
}

export function dashboardJson(data: unknown, status = 200) {
  return NextResponse.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store, max-age=0",
      Pragma: "no-cache",
    },
  });
}
