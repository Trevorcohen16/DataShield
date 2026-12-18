import { describe, expect, it } from "vitest";
import { canChangeOperatorRole } from "./operator-invariants";

describe("operator ownership invariants", () => {
  it("allows an owner to be demoted when another active owner remains", () => {
    expect(canChangeOperatorRole({
      currentRole: "owner",
      nextRole: "admin",
      activeOwnerCount: 2,
    })).toEqual({ allowed: true });
  });

  it("prevents demoting the final active owner", () => {
    expect(canChangeOperatorRole({
      currentRole: "owner",
      nextRole: "admin",
      activeOwnerCount: 1,
    })).toEqual({
      allowed: false,
      reason: "last_owner_must_remain",
    });
  });

  it("prevents deleting the final active owner", () => {
    expect(canChangeOperatorRole({
      currentRole: "owner",
      nextRole: null,
      activeOwnerCount: 1,
    })).toEqual({
      allowed: false,
      reason: "last_owner_must_remain",
    });
  });

  it("allows changes to non-owner operators even when there is one owner", () => {
    expect(canChangeOperatorRole({
      currentRole: "admin",
      nextRole: "viewer",
      activeOwnerCount: 1,
    })).toEqual({ allowed: true });
  });

  it("rejects invalid owner counts", () => {
    expect(() => canChangeOperatorRole({
      currentRole: "owner",
      nextRole: "viewer",
      activeOwnerCount: -1,
    })).toThrow("activeOwnerCount must be a non-negative integer.");
  });
});
