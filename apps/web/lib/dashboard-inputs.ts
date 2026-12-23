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


function isNullableDate(value: unknown): value is string | null {
  return value === null || (
    typeof value === "string" &&
    Number.isFinite(Date.parse(value))
  );
}

export function sanitizeOrganizationListResponse(value: unknown) {
  if (!Array.isArray(value) || value.length > 100) return null;
  const organizations = value.map(sanitizeOrganizationResponse);
  if (organizations.some((item) => item === null)) return null;
  return organizations;
}

export function sanitizeAPIKeyListResponse(value: unknown) {
  if (!Array.isArray(value) || value.length > 100) return null;

  const keys = value.map((item) => {
    if (!isRecord(item)) return null;
    if (
      typeof item.id !== "string" ||
      !isUUID(item.id) ||
      typeof item.name !== "string" ||
      item.name.length < 1 ||
      item.name.length > 100 ||
      typeof item.key_prefix !== "string" ||
      item.key_prefix.length < 1 ||
      item.key_prefix.length > 32 ||
      !Array.isArray(item.scopes) ||
      item.scopes.length < 1 ||
      item.scopes.length > 2 ||
      !item.scopes.every((scope) => scope === "inspect" || scope === "anonymize") ||
      new Set(item.scopes).size !== item.scopes.length ||
      typeof item.is_active !== "boolean" ||
      typeof item.created_at !== "string" ||
      !Number.isFinite(Date.parse(item.created_at)) ||
      !isNullableDate(item.expires_at) ||
      !isNullableDate(item.last_used_at) ||
      !isNullableDate(item.revoked_at)
    ) {
      return null;
    }

    return {
      id: item.id,
      name: item.name,
      key_prefix: item.key_prefix,
      scopes: [...item.scopes],
      is_active: item.is_active,
      created_at: item.created_at,
      expires_at: item.expires_at,
      last_used_at: item.last_used_at,
      revoked_at: item.revoked_at,
    };
  });

  if (keys.some((item) => item === null)) return null;
  return keys;
}


export type AuditEventSummary = {
  id: string;
  organization_id: string | null;
  actor_type: string;
  action: string;
  resource_type: string;
  resource_id: string;
  created_at: string;
};

export function sanitizeAuditEventListResponse(value: unknown): AuditEventSummary[] | null {
  if (!Array.isArray(value) || value.length > 100) return null;
  const events = value.map((item): AuditEventSummary | null => {
    if (!isRecord(item)) return null;
    if (
      typeof item.id !== "string" ||
      !isUUID(item.id) ||
      !(item.organization_id === null || (typeof item.organization_id === "string" && isUUID(item.organization_id))) ||
      typeof item.actor_type !== "string" ||
      item.actor_type.length < 1 ||
      item.actor_type.length > 32 ||
      typeof item.action !== "string" ||
      item.action.length < 1 ||
      item.action.length > 80 ||
      typeof item.resource_type !== "string" ||
      item.resource_type.length < 1 ||
      item.resource_type.length > 40 ||
      typeof item.resource_id !== "string" ||
      item.resource_id.length < 1 ||
      item.resource_id.length > 64 ||
      typeof item.created_at !== "string" ||
      !Number.isFinite(Date.parse(item.created_at))
    ) return null;
    return {
      id: item.id,
      organization_id: item.organization_id,
      actor_type: item.actor_type,
      action: item.action,
      resource_type: item.resource_type,
      resource_id: item.resource_id,
      created_at: item.created_at,
    };
  });
  if (events.some((event) => event === null)) return null;
  return events as AuditEventSummary[];
}


export type UsageSummary = {
  organization_id: string;
  total_requests: number;
  inspect_requests: number;
  anonymize_requests: number;
  inspected_characters: number;
  average_duration_ms: number;
  period_start: string | null;
  period_end: string | null;
};

export function sanitizeUsageSummaryResponse(
  value: unknown,
  expectedOrganizationId: string,
): UsageSummary | null {
  if (!isRecord(value)) return null;
  const integerFields = [
    "total_requests",
    "inspect_requests",
    "anonymize_requests",
    "inspected_characters",
  ] as const;
  if (
    value.organization_id !== expectedOrganizationId ||
    !integerFields.every((field) =>
      typeof value[field] === "number" &&
      Number.isSafeInteger(value[field]) &&
      value[field] >= 0
    ) ||
    typeof value.inspect_requests !== "number" ||
    typeof value.anonymize_requests !== "number" ||
    typeof value.total_requests !== "number" ||
    value.inspect_requests + value.anonymize_requests !== value.total_requests ||
    typeof value.average_duration_ms !== "number" ||
    !Number.isFinite(value.average_duration_ms) ||
    value.average_duration_ms < 0 ||
    !isNullableDate(value.period_start) ||
    !isNullableDate(value.period_end)
  ) return null;

  return {
    organization_id: value.organization_id,
    total_requests: value.total_requests,
    inspect_requests: value.inspect_requests,
    anonymize_requests: value.anonymize_requests,
    inspected_characters: value.inspected_characters,
    average_duration_ms: value.average_duration_ms,
    period_start: value.period_start,
    period_end: value.period_end,
  };
}
