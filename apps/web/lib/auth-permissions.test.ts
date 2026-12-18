import { describe, expect, it } from "vitest";
import { adminRole, ownerRole, viewerRole } from "./auth-permissions";

describe("operator role permissions", () => {
  it("allows the owner to manage DataShield dashboard resources", () => {
    expect(
      ownerRole.authorize({ dashboard: ["manage"], organizations: ["create"] })
        .success,
    ).toBe(true);
  });

  it("does not grant Better Auth user-role mutation to any dashboard role", () => {
    for (const role of [ownerRole, adminRole, viewerRole]) {
      expect(role.authorize({ user: ["set-role"] }).success).toBe(false);
    }
  });

  it("does not grant user bans, deletion, or session revocation", () => {
    for (const role of [ownerRole, adminRole, viewerRole]) {
      expect(role.authorize({ user: ["ban"] }).success).toBe(false);
      expect(role.authorize({ user: ["delete"] }).success).toBe(false);
      expect(role.authorize({ session: ["revoke"] }).success).toBe(false);
    }
  });

  it("keeps viewer permissions read-only", () => {
    expect(viewerRole.authorize({ dashboard: ["read"] }).success).toBe(true);
    expect(viewerRole.authorize({ apiKeys: ["create"] }).success).toBe(false);
    expect(viewerRole.authorize({ organizations: ["create"] }).success).toBe(
      false,
    );
  });
});
