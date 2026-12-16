import { headers } from "next/headers";
import { auth } from "@/lib/auth";
import { authorizeDashboardRole, type DashboardRole } from "@/lib/authorization-policy";

export type { DashboardRole } from "@/lib/authorization-policy";

export async function getDashboardSession() {
  return auth.api.getSession({ headers: await headers() });
}

export async function requireDashboardRole(allowedRoles: readonly DashboardRole[]) {
  const session = await getDashboardSession();

  if (!session) {
    return { ok: false as const, status: 401 as const };
  }

  // The role is server-managed by Better Auth and is never accepted from
  // public sign-up or user profile updates.
  const authorization = authorizeDashboardRole(session.user.role, allowedRoles);
  if (!authorization.ok) {
    return authorization;
  }

  return { ok: true as const, session, role: authorization.role };
}
