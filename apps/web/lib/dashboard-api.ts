import "server-only";

type APIResult =
  | { ok: true; status: number; data: unknown }
  | { ok: false; status: number; error: string };

function getConfiguration():
  | { ok: true; baseUrl: string; adminKey: string }
  | { ok: false; error: string } {
  const rawBaseUrl = process.env.DATASHIELD_API_BASE_URL;
  const adminKey = process.env.DATASHIELD_ADMIN_API_KEY;

  if (!rawBaseUrl || !adminKey) {
    return { ok: false, error: "The DataShield API connection is not configured." };
  }

  try {
    const url = new URL(rawBaseUrl);
    if (
      url.username || url.password || url.search || url.hash ||
      (process.env.NODE_ENV === "production" && url.protocol !== "https:")
    ) {
      return { ok: false, error: "The DataShield API URL configuration is invalid." };
    }
    return { ok: true, baseUrl: url.toString().replace(/\/+$/, ""), adminKey };
  } catch {
    return { ok: false, error: "The DataShield API URL configuration is invalid." };
  }
}

function safeDetail(data: unknown, status: number): string {
  if (status < 500 && typeof data === "object" && data !== null && "detail" in data &&
      typeof data.detail === "string") return data.detail.slice(0, 240);
  return "The DataShield API could not complete the request.";
}

export async function callDataShieldAdminAPI(
  path: string,
  method: "GET" | "POST" | "DELETE",
  body?: Record<string, unknown>,
): Promise<APIResult> {
  const config = getConfiguration();
  if (!config.ok) return { ok: false, status: 503, error: config.error };

  try {
    const response = await fetch(`${config.baseUrl}${path}`, {
      method,
      headers: {
        "X-DataShield-Admin-Key": config.adminKey,
        ...(body ? { "Content-Type": "application/json" } : {}),
        Accept: "application/json",
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(20_000),
    });

    const contentType = response.headers.get("content-type") ?? "";
    const raw = await response.text();
    let data: unknown = null;
    if (raw) {
      try { data = JSON.parse(raw); } catch { data = null; }
    }

    if (!contentType.toLowerCase().includes("application/json") || data === null) {
      // Log only transport metadata. Never log response bodies, credentials, or submitted data.
      console.error("[DataShield upstream]", {
        path, method, status: response.status,
        contentType: contentType.slice(0, 100),
        responseBytes: new TextEncoder().encode(raw).byteLength,
      });
      return {
        ok: false,
        status: response.status >= 400 ? response.status : 502,
        error: response.status >= 500
          ? "The DataShield API is temporarily unavailable. Please retry in a moment."
          : `The API gateway returned an unexpected response (HTTP ${response.status}).`,
      };
    }

    if (!response.ok) {
      return {
        ok: false,
        status: response.status < 500 ? response.status : 502,
        error: safeDetail(data, response.status),
      };
    }

    return { ok: true, status: response.status, data };
  } catch (error) {
    console.error("[DataShield upstream request failed]", {
      path, method,
      reason: error instanceof Error ? error.name : "UnknownError",
    });
    return { ok: false, status: 502, error: "The DataShield API is unavailable. Please retry shortly." };
  }
}
