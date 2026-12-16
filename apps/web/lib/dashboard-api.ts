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
      url.username ||
      url.password ||
      url.search ||
      url.hash ||
      (process.env.NODE_ENV === "production" && url.protocol !== "https:")
    ) {
      return { ok: false, error: "The DataShield API URL configuration is invalid." };
    }
    return {
      ok: true,
      baseUrl: url.toString().replace(/\/+$/, ""),
      adminKey,
    };
  } catch {
    return { ok: false, error: "The DataShield API URL configuration is invalid." };
  }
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
      signal: AbortSignal.timeout(10_000),
    });

    const contentType = response.headers.get("content-type") ?? "";
    if (!contentType.toLowerCase().includes("application/json")) {
      return { ok: false, status: 502, error: "The DataShield API returned an unexpected response." };
    }

    const data: unknown = await response.json();
    if (!response.ok) {
      const detail =
        typeof data === "object" &&
        data !== null &&
        "detail" in data &&
        typeof data.detail === "string" &&
        response.status < 500
          ? data.detail
          : "The DataShield API could not complete the request.";
      return { ok: false, status: response.status < 500 ? response.status : 502, error: detail };
    }

    return { ok: true, status: response.status, data };
  } catch {
    // Never include request headers, credentials, or upstream exception details.
    return { ok: false, status: 502, error: "The DataShield API is unavailable." };
  }
}
