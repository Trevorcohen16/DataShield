import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("server-only", () => ({}));

import { callDataShieldAdminAPI } from "./dashboard-api";

describe("callDataShieldAdminAPI", () => {
  beforeEach(() => {
    vi.stubEnv("DATASHIELD_API_BASE_URL", "https://api.example.com");
    vi.stubEnv("DATASHIELD_ADMIN_API_KEY", "server-only-test-secret");
    vi.stubEnv("NODE_ENV", "test");
    vi.stubGlobal("fetch", vi.fn());
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("sends the admin credential only to the configured API and disables caching and redirects", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(
      Response.json({ id: "org-1", name: "Example" }),
    );

    const result = await callDataShieldAdminAPI("/api/v1/admin/organizations", "GET");

    expect(result).toEqual({
      ok: true,
      status: 200,
      data: { id: "org-1", name: "Example" },
    });
    expect(fetch).toHaveBeenCalledTimes(1);
    const [url, init] = vi.mocked(fetch).mock.calls[0];
    expect(url).toBe("https://api.example.com/api/v1/admin/organizations");
    expect(new Headers(init?.headers).get("X-DataShield-Admin-Key")).toBe("server-only-test-secret");
    expect(init?.cache).toBe("no-store");
    expect(init?.redirect).toBe("error");
    expect(init?.signal).toBeInstanceOf(AbortSignal);
  });

  it("does not disclose upstream response details for server errors", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(
      Response.json({ detail: "database password leaked", api_key: "secret" }, { status: 500 }),
    );

    const result = await callDataShieldAdminAPI("/api/v1/admin/organizations", "GET");

    expect(result).toEqual({
      ok: false,
      status: 502,
      error: "The DataShield API could not complete the request.",
    });
    expect(JSON.stringify(result)).not.toContain("database password");
    expect(JSON.stringify(result)).not.toContain("secret");
  });

  it("returns a sanitized unavailable error when fetch rejects, including redirect rejection", async () => {
    vi.mocked(fetch).mockRejectedValueOnce(new TypeError("redirect included credential"));

    const result = await callDataShieldAdminAPI("/api/v1/admin/organizations", "GET");

    expect(result).toEqual({
      ok: false,
      status: 502,
      error: "The DataShield API is unavailable.",
    });
    expect(JSON.stringify(result)).not.toContain("credential");
  });

  it("fails closed when production is configured with a non-HTTPS API URL", async () => {
    vi.stubEnv("NODE_ENV", "production");
    vi.stubEnv("DATASHIELD_API_BASE_URL", "http://api.example.com");

    const result = await callDataShieldAdminAPI("/api/v1/admin/organizations", "GET");

    expect(result).toEqual({
      ok: false,
      status: 503,
      error: "The DataShield API URL configuration is invalid.",
    });
    expect(fetch).not.toHaveBeenCalled();
  });

  it("rejects API URLs containing credentials, query strings, or fragments", async () => {
    for (const invalidUrl of [
      "https://user:password@api.example.com",
      "https://api.example.com?token=secret",
      "https://api.example.com#fragment",
    ]) {
      vi.stubEnv("DATASHIELD_API_BASE_URL", invalidUrl);
      const result = await callDataShieldAdminAPI("/api/v1/admin/organizations", "GET");
      expect(result.ok).toBe(false);
      if (!result.ok) expect(result.status).toBe(503);
    }
    expect(fetch).not.toHaveBeenCalled();
  });

  it("rejects non-JSON upstream responses", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(
      new Response("<html>proxy error</html>", {
        status: 502,
        headers: { "Content-Type": "text/html" },
      }),
    );

    const result = await callDataShieldAdminAPI("/api/v1/admin/organizations", "GET");

    expect(result).toEqual({
      ok: false,
      status: 502,
      error: "The DataShield API returned an unexpected response.",
    });
  });
});
