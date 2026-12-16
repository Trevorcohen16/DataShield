export type OrganizationInput = { name: string; slug: string };
export type APIKeyInput = {
  name: string;
  scopes: Array<"inspect" | "anonymize">;
  expires_at?: string;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function parseOrganizationInput(value: unknown): OrganizationInput | null {
  if (!isRecord(value)) return null;
  if (typeof value.name !== "string" || typeof value.slug !== "string") return null;

  const name = value.name.trim();
  const slug = value.slug.trim();
  if (name.length < 1 || name.length > 160) return null;
  if (slug.length < 2 || slug.length > 80) return null;
  if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug)) return null;

  return { name, slug };
}

export function parseAPIKeyInput(value: unknown): APIKeyInput | null {
  if (!isRecord(value)) return null;
  if (typeof value.name !== "string") return null;

  const name = value.name.trim();
  if (name.length < 1 || name.length > 100) return null;
  if (!Array.isArray(value.scopes) || value.scopes.length < 1 || value.scopes.length > 2) {
    return null;
  }
  if (!value.scopes.every((scope) => scope === "inspect" || scope === "anonymize")) {
    return null;
  }
  const scopes = [...new Set(value.scopes)] as Array<"inspect" | "anonymize">;
  if (scopes.length !== value.scopes.length) return null;

  if (value.expires_at !== undefined && value.expires_at !== null) {
    if (typeof value.expires_at !== "string" || !Number.isFinite(Date.parse(value.expires_at))) {
      return null;
    }
    return { name, scopes, expires_at: value.expires_at };
  }

  return { name, scopes };
}

export function isUUID(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

export function isSameOrigin(origin: string | null, expectedOrigin: string): boolean {
  if (!origin) return false;
  try {
    const parsedOrigin = new URL(origin);
    return origin === parsedOrigin.origin && parsedOrigin.origin === new URL(expectedOrigin).origin;
  } catch {
    return false;
  }
}

export function parseJsonObject(raw: string): Record<string, unknown> | null {
  if (new TextEncoder().encode(raw).byteLength > 8_192) return null;
  try {
    const value: unknown = JSON.parse(raw);
    return isRecord(value) ? value : null;
  } catch {
    return null;
  }
}
