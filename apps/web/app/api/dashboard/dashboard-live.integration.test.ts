import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { createHash, randomUUID } from "node:crypto";
import { spawn, type ChildProcess } from "node:child_process";
import { createServer } from "node:net";
import { resolve } from "node:path";

const { requireDashboardRole } = vi.hoisted(() => ({
  requireDashboardRole: vi.fn(),
}));

vi.mock("@/lib/authorization", () => ({ requireDashboardRole }));
vi.mock("server-only", () => ({}));

import { GET as getOrganizations, POST as createOrganization } from "@/app/api/dashboard/organizations/route";
import { GET as getKeys, POST as createKey } from "@/app/api/dashboard/organizations/[organizationId]/keys/route";
import { DELETE as revokeKey } from "@/app/api/dashboard/keys/[keyId]/route";

const ADMIN_KEY = "ci-live-bff-admin-credential";
const DATABASE_URL = process.env.DATASHIELD_DATABASE_URL ??
  "postgresql+psycopg://ci:ci@127.0.0.1:5432/datashield_ci";
let apiProcess: ChildProcess | undefined;
let apiBaseUrl = "";

async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolveListen, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolveListen);
  });
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Could not allocate API test port");
  const port = address.port;
  await new Promise<void>((resolveClose, reject) =>
    server.close(error => error ? reject(error) : resolveClose()),
  );
  return port;
}

async function waitForAPI(child: ChildProcess, url: string): Promise<void> {
  for (let attempt = 0; attempt < 60; attempt += 1) {
    if (child.exitCode !== null) throw new Error(`FastAPI test process exited with ${child.exitCode}`);
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(500) });
      if (response.ok) return;
    } catch {
      // The server may still be importing dependencies or connecting to PostgreSQL.
    }
    await new Promise(resolveDelay => setTimeout(resolveDelay, 250));
  }
  child.kill("SIGTERM");
  throw new Error("FastAPI test service did not become healthy");
}

function request(path: string, method: string, body?: unknown) {
  return new Request(`https://dashboard.example.test${path}`, {
    method,
    headers: {
      origin: "https://dashboard.example.test",
      ...(body === undefined ? {} : { "content-type": "application/json" }),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
}

describe("dashboard BFF against live FastAPI and PostgreSQL", () => {
  beforeAll(async () => {
    const port = await freePort();
    apiBaseUrl = `http://127.0.0.1:${port}`;
    const apiDirectory = resolve(process.cwd(), "../api");
    apiProcess = spawn(
      "python",
      ["-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", String(port)],
      {
        cwd: apiDirectory,
        env: {
          ...process.env,
          PYTHONPATH: apiDirectory,
          DATASHIELD_DATABASE_URL: DATABASE_URL,
          DATASHIELD_ADMIN_API_KEY_SHA256: createHash("sha256").update(ADMIN_KEY).digest("hex"),
          DATASHIELD_DATABASE_AUTH_ENABLED: "false",
          DATASHIELD_RATE_LIMIT: "60",
          DATASHIELD_RATE_WINDOW_SECONDS: "60",
        },
        stdio: "ignore",
      },
    );
    process.env.DATASHIELD_API_BASE_URL = apiBaseUrl;
    process.env.DATASHIELD_ADMIN_API_KEY = ADMIN_KEY;
    process.env.BETTER_AUTH_URL = "https://dashboard.example.test";
    await waitForAPI(apiProcess, `${apiBaseUrl}/health`);
  }, 20_000);

  beforeEach(() => {
    requireDashboardRole.mockResolvedValue({
      ok: true,
      role: "owner",
      session: { user: { id: "ci-owner" } },
    });
  });

  afterAll(() => {
    apiProcess?.kill("SIGTERM");
    delete process.env.DATASHIELD_API_BASE_URL;
    delete process.env.DATASHIELD_ADMIN_API_KEY;
  });

  it("creates an organization and key, reads safe metadata, and revokes through the complete BFF/API/database path", async () => {
    const slug = `ci-live-${randomUUID().slice(0, 8)}`;
    const organizationResponse = await createOrganization(
      request("/api/dashboard/organizations", "POST", {
        name: "Live integration tenant",
        slug,
      }),
    );
    expect(organizationResponse.status).toBe(201);
    expect(organizationResponse.headers.get("cache-control")).toContain("no-store");
    const organization = await organizationResponse.json();
    expect(organization.slug).toBe(slug);
    expect(organization.id).toMatch(/^[0-9a-f-]{36}$/i);

    const issuedResponse = await createKey(
      request(`/api/dashboard/organizations/${organization.id}/keys`, "POST", {
        name: "CI live key",
        scopes: ["inspect"],
      }),
      { params: Promise.resolve({ organizationId: organization.id }) },
    );
    expect(issuedResponse.status).toBe(201);
    const issued = await issuedResponse.json();
    expect(issued.api_key).toMatch(/^ds_live_/);
    const rawKey = issued.api_key as string;
    expect(rawKey).not.toContain(ADMIN_KEY);

    const listedResponse = await getKeys(
      request(`/api/dashboard/organizations/${organization.id}/keys`, "GET"),
      { params: Promise.resolve({ organizationId: organization.id }) },
    );
    expect(listedResponse.status).toBe(200);
    const listed = await listedResponse.json();
    expect(listed).toHaveLength(1);
    expect(listed[0].id).toBe(issued.id);
    expect(JSON.stringify(listed)).not.toContain(rawKey);
    expect(JSON.stringify(listed)).not.toContain("key_hash");

    const organizationsResponse = await getOrganizations();
    expect(organizationsResponse.status).toBe(200);
    expect((await organizationsResponse.json()).some((item: { id: string }) => item.id === organization.id)).toBe(true);

    const revokeResponse = await revokeKey(
      request(`/api/dashboard/keys/${issued.id}`, "DELETE"),
      { params: Promise.resolve({ keyId: issued.id }) },
    );
    expect(revokeResponse.status).toBe(200);
    expect(await revokeResponse.json()).toMatchObject({ id: issued.id, revoked: true });

    const afterRevoke = await getKeys(
      request(`/api/dashboard/organizations/${organization.id}/keys`, "GET"),
      { params: Promise.resolve({ organizationId: organization.id }) },
    );
    expect(afterRevoke.status).toBe(200);
    expect((await afterRevoke.json())[0].revoked_at).toBeTruthy();
  });
});
