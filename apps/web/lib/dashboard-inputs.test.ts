import { describe, expect, it } from "vitest";
import {
  isSameOrigin,
  isUUID,
  parseAPIKeyInput,
  parseJsonObject,
  parseOrganizationInput,
  sanitizeAPIKeyCreatedResponse,
  sanitizeAPIKeyListResponse,
  sanitizeAPIKeyRevokedResponse,
  sanitizeAuditEventListResponse,
  sanitizeOrganizationListResponse,
  sanitizeOrganizationResponse,
  sanitizeUsageSummaryResponse,
} from "./dashboard-inputs";

describe("dashboard request validation", () => {
  it("accepts a valid organization and trims its name", () => {
    expect(parseOrganizationInput({ name: "  Acme  ", slug: "acme" })).toEqual({
      name: "Acme",
      slug: "acme",
    });
  });

  it("rejects invalid organization slugs and oversized names", () => {
    expect(parseOrganizationInput({ name: "Acme", slug: "Acme Inc" })).toBeNull();
    expect(parseOrganizationInput({ name: "x".repeat(161), slug: "acme" })).toBeNull();
  });

  it("accepts only known, unique API key scopes", () => {
    expect(parseAPIKeyInput({ name: "Production", scopes: ["inspect", "anonymize"] })).toEqual({
      name: "Production",
      scopes: ["inspect", "anonymize"],
    });
    expect(parseAPIKeyInput({ name: "Bad", scopes: ["admin"] })).toBeNull();
    expect(parseAPIKeyInput({ name: "Duplicate", scopes: ["inspect", "inspect"] })).toBeNull();
  });

  it("rejects malformed expiry timestamps", () => {
    expect(parseAPIKeyInput({ name: "Key", scopes: ["inspect"], expires_at: "tomorrow" })).toBeNull();
    expect(parseAPIKeyInput({ name: "Key", scopes: ["inspect"], expires_at: "2027-01-01T12:00:00" })).toBeNull();
    expect(parseAPIKeyInput({ name: "Key", scopes: ["inspect"], expires_at: "2027-01-01T12:00:00Z" })).not.toBeNull();
  });

  it("validates UUID path parameters", () => {
    expect(isUUID("8c6d8a5e-6f2a-4a44-9a1f-3a7b1e4c5d6f")).toBe(true);
    expect(isUUID("../../admin")).toBe(false);
  });

  it("requires an exact same-origin request", () => {
    expect(isSameOrigin("https://dashboard.example.com", "https://dashboard.example.com")).toBe(true);
    expect(isSameOrigin("https://evil.example", "https://dashboard.example.com")).toBe(false);
    expect(isSameOrigin("https://dashboard.example.com/path", "https://dashboard.example.com")).toBe(false);
    expect(isSameOrigin(null, "https://dashboard.example.com")).toBe(false);
  });

  it("allowlists organization response fields", () => {
    const result = sanitizeOrganizationResponse({
      id: "8c6d8a5e-6f2a-4a44-9a1f-3a7b1e4c5d6f",
      name: "Acme",
      slug: "acme",
      status: "active",
      created_at: "2026-12-16T12:00:00Z",
      internal_secret: "must-not-pass-through",
    });
    expect(result).not.toBeNull();
    expect(result).not.toHaveProperty("internal_secret");
  });

  it("allows only the one-time API key issuance fields", () => {
    const result = sanitizeAPIKeyCreatedResponse({
      id: "8c6d8a5e-6f2a-4a44-9a1f-3a7b1e4c5d6f",
      name: "Production",
      key_prefix: "dsk_live",
      api_key: "dsk_live_secret_once",
      scopes: ["inspect"],
      created_at: "2026-12-16T12:00:00Z",
      expires_at: null,
      warning: "Copy now",
      debug: "must-not-pass-through",
    });
    expect(result).not.toBeNull();
    expect(result).not.toHaveProperty("debug");
    expect(result?.api_key).toBe("dsk_live_secret_once");
    expect(sanitizeAPIKeyCreatedResponse({ api_key: "partial" })).toBeNull();
  });

  it("allowlists organization and API key metadata lists", () => {
    const organization = {
      id: "8c6d8a5e-6f2a-4a44-9a1f-3a7b1e4c5d6f",
      name: "Acme",
      slug: "acme",
      status: "active",
      created_at: "2026-12-16T12:00:00Z",
      secret: "discard",
    };
    expect(sanitizeOrganizationListResponse([organization])).toEqual([{
      id: organization.id,
      name: "Acme",
      slug: "acme",
      status: "active",
      created_at: organization.created_at,
    }]);

    const key = {
      id: "8c6d8a5e-6f2a-4a44-9a1f-3a7b1e4c5d6f",
      name: "Production",
      key_prefix: "ds_live_abc",
      scopes: ["inspect"],
      is_active: true,
      created_at: "2026-12-16T12:00:00Z",
      expires_at: null,
      last_used_at: null,
      revoked_at: null,
      key_hash: "must-not-pass",
      api_key: "must-not-pass",
    };
    const safeKeys = sanitizeAPIKeyListResponse([key]);
    expect(safeKeys).not.toBeNull();
    expect(safeKeys?.[0]).not.toHaveProperty("key_hash");
    expect(safeKeys?.[0]).not.toHaveProperty("api_key");
  });

  it("accepts only a confirmed key-revocation response", () => {
    expect(sanitizeAPIKeyRevokedResponse({
      id: "8c6d8a5e-6f2a-4a44-9a1f-3a7b1e4c5d6f",
      revoked: true,
      debug: "ignored",
    })).toEqual({
      id: "8c6d8a5e-6f2a-4a44-9a1f-3a7b1e4c5d6f",
      revoked: true,
    });
    expect(sanitizeAPIKeyRevokedResponse({ id: "bad", revoked: true })).toBeNull();
  });

  it("rejects malformed and oversized JSON bodies", () => {
    expect(parseJsonObject('{"name":"Acme"}')).toEqual({ name: "Acme" });
    expect(parseJsonObject("[]")).toBeNull();
    expect(parseJsonObject("{")).toBeNull();
    expect(parseJsonObject(JSON.stringify({ data: "x".repeat(9_000) }))).toBeNull();
  });
});


describe("audit event response validation", () => {
  it("accepts safe audit metadata and strips unexpected details", () => {
    const event = {
      id: "123e4567-e89b-42d3-a456-426614174000",
      organization_id: "123e4567-e89b-42d3-a456-426614174001",
      actor_type: "bootstrap_admin_key",
      action: "api_key.created",
      resource_type: "api_key",
      resource_id: "123e4567-e89b-42d3-a456-426614174002",
      created_at: "2026-12-18T12:00:00Z",
      details: { api_key: "must-never-reach-browser" },
    };
    expect(sanitizeAuditEventListResponse([event])).toEqual([{
      id: event.id,
      organization_id: event.organization_id,
      actor_type: event.actor_type,
      action: event.action,
      resource_type: event.resource_type,
      resource_id: event.resource_id,
      created_at: event.created_at,
    }]);
  });

  it("rejects malformed audit metadata and oversized collections", () => {
    expect(sanitizeAuditEventListResponse([{ id: "bad" }])).toBeNull();
    expect(sanitizeAuditEventListResponse(Array.from({ length: 101 }, () => ({})))).toBeNull();
  });
});


describe("usage summary response validation", () => {
  const organizationId = "8c6d8a5e-6f2a-4a44-9a1f-3a7b1e4c5d6f";
  const validUsage = {
    organization_id: organizationId,
    total_requests: 12,
    inspect_requests: 8,
    anonymize_requests: 4,
    inspected_characters: 2400,
    average_duration_ms: 3.25,
    period_start: "2026-12-01T00:00:00Z",
    period_end: null,
  };

  it("accepts privacy-safe aggregate usage metrics", () => {
    expect(sanitizeUsageSummaryResponse(validUsage, organizationId)).toEqual(validUsage);
  });

  it("rejects usage data for another organization", () => {
    expect(sanitizeUsageSummaryResponse(
      { ...validUsage, organization_id: "9c6d8a5e-6f2a-4a44-9a1f-3a7b1e4c5d6f" },
      organizationId,
    )).toBeNull();
  });

  it("rejects inconsistent request totals and negative metrics", () => {
    expect(sanitizeUsageSummaryResponse({ ...validUsage, total_requests: 13 }, organizationId)).toBeNull();
    expect(sanitizeUsageSummaryResponse({ ...validUsage, inspected_characters: -1 }, organizationId)).toBeNull();
  });

  it("rejects non-finite latency and malformed dates", () => {
    expect(sanitizeUsageSummaryResponse({ ...validUsage, average_duration_ms: Number.NaN }, organizationId)).toBeNull();
    expect(sanitizeUsageSummaryResponse({ ...validUsage, period_start: "not-a-date" }, organizationId)).toBeNull();
  });
});
