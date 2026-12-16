import { describe, expect, it } from "vitest";
import { authorizeDashboardRole } from "./authorization-policy";

describe("authorizeDashboardRole", () => {
  it("allows an owner when the route permits owners", () => {
    expect(authorizeDashboardRole("owner", ["owner"])).toEqual({
      ok: true,
      role: "owner",
    });
  });

  it("allows an admin when the route permits admins", () => {
    expect(authorizeDashboardRole("admin", ["admin", "owner"])).toEqual({
      ok: true,
      role: "admin",
    });
  });

  it("allows a viewer only when the route explicitly permits viewers", () => {
    expect(authorizeDashboardRole("viewer", ["viewer"])).toEqual({
      ok: true,
      role: "viewer",
    });
  });

  it("denies a viewer from an admin-only route", () => {
    expect(authorizeDashboardRole("viewer", ["admin", "owner"])).toEqual({
      ok: false,
      status: 403,
    });
  });

  it("denies an admin from an owner-only route", () => {
    expect(authorizeDashboardRole("admin", ["owner"])).toEqual({
      ok: false,
      status: 403,
    });
  });

  it.each([null, undefined, "", "superuser", 1, {}, ["owner"]])(
    "fails closed for an unknown role value: %s",
    (role) => {
      expect(authorizeDashboardRole(role, ["owner", "admin", "viewer"])).toEqual({
        ok: false,
        status: 403,
      });
    },
  );
});
