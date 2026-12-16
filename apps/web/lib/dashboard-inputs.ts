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
    if (
      typeof value.expires_at !== "string" ||
      !/T.*(?:Z|[+-][0-9]{2}:[0-9]{2})$/i.test(value.expires_at) ||
      !Number.isFinite(Date.parse(value.expires_at))
    ) {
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

export function sanitizeOrganizationResponse(value: unknown) {
  if (!isRecord(value)) return null;
  if (
    typeof value.id !== "string" ||
    !isUUID(value.id) ||
    typeof value.name !== "string" ||
    value.name.length < 1 ||
    value.name.length > 160 ||
    typeof value.slug !== "string" ||
    !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(value.slug) ||
    (value.status !== "active" && value.status !== "suspended") ||
    typeof value.created_at !== "string" ||
    !Number.isFinite(Date.parse(value.created_at))
  ) {
    return null;
  }
  return {
    id: value.id,
    name: value.name,
    slug: value.slug,
    status: value.status,
    created_at: value.created_at,
  };
}

export function sanitizeAPIKeyCreatedResponse(value: unknown) {
  if (!isRecord(value)) return null;
  if (
    typeof value.id !== "string" ||
    !isUUID(value.id) ||
    typeof value.name !== "string" ||
    value.name.length < 1 ||
    value.name.length > 100 ||
    typeof value.key_prefix !== "string" ||
    value.key_prefix.length < 1 ||
    value.key_prefix.length > 32 ||
    typeof value.api_key !== "string" ||
    value.api_key.length < 1 ||
    value.api_key.length > 512 ||
    !Array.isArray(value.scopes) ||
    value.scopes.length < 1 ||
    value.scopes.length > 2 ||
    !value.scopes.every((scope) => scope === "inspect" || scope === "anonymize") ||
    new Set(value.scopes).size !== value.scopes.length ||
    typeof value.created_at !== "string" ||
    !Number.isFinite(Date.parse(value.created_at)) ||
    (value.expires_at !== null &&
      (typeof value.expires_at !== "string" || !Number.isFinite(Date.parse(value.expires_at)))) ||
    typeof value.warning !== "string" ||
    value.warning.length > 256
  ) {
    return null;
  }

  return {
    id: value.id,
    name: value.name,
    key_prefix: value.key_prefix,
    api_key: value.api_key,
    scopes: [...value.scopes],
    created_at: value.created_at,
    expires_at: value.expires_at,
    warning: value.warning,
  };
}

export function sanitizeAPIKeyRevokedResponse(value: unknown) {
  if (!isRecord(value)) return null;
  if (typeof value.id !== "string" || !isUUID(value.id) || value.revoked !== true) {
    return null;
  }
  return { id: value.id, revoked: true };
}
