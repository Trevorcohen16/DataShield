import { describe, expect, it } from "vitest";
import {
  isSameOrigin,
  isUUID,
  parseAPIKeyInput,
  parseJsonObject,
  parseOrganizationInput,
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

  it("rejects malformed and oversized JSON bodies", () => {
    expect(parseJsonObject('{"name":"Acme"}')).toEqual({ name: "Acme" });
    expect(parseJsonObject("[]")).toBeNull();
    expect(parseJsonObject("{")).toBeNull();
    expect(parseJsonObject(JSON.stringify({ data: "x".repeat(9_000) }))).toBeNull();
  });
});
