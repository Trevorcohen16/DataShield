export type DashboardRole = "owner" | "admin" | "viewer";

export type RoleAuthorization =
  | { ok: true; role: DashboardRole }
  | { ok: false; status: 403 };

/**
 * Validate the database-backed role before authorizing a dashboard request.
 * Unknown or malformed role values fail closed.
 */
export function authorizeDashboardRole(
  role: unknown,
  allowedRoles: readonly DashboardRole[],
): RoleAuthorization {
  if (role !== "owner" && role !== "admin" && role !== "viewer") {
    return { ok: false, status: 403 };
  }

  if (!allowedRoles.includes(role)) {
    return { ok: false, status: 403 };
  }

  return { ok: true, role };
}
