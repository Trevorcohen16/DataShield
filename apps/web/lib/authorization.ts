import { headers } from "next/headers";
import { auth } from "@/lib/auth";

export type DashboardRole = "owner" | "admin" | "viewer";

export async function getDashboardSession() {
  return auth.api.getSession({ headers: await headers() });
}

export async function requireDashboardRole(allowedRoles: readonly DashboardRole[]) {
  const session = await getDashboardSession();

  if (!session) {
    return { ok: false as const, status: 401 as const };
  }

  // The role is a server-managed Better Auth additional field. It is not
  // accepted from sign-up or profile-update requests (input: false).
  const role = session.user.role as DashboardRole;
  if (!allowedRoles.includes(role)) {
    return { ok: false as const, status: 403 as const };
  }

  return { ok: true as const, session, role };
}
