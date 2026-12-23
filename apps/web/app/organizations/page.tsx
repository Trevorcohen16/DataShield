import { redirect } from "next/navigation";
import { OrganizationManager } from "@/components/organization-manager";
import { DashboardShell } from "@/components/dashboard-shell";
import { requireDashboardRole } from "@/lib/authorization";

export default async function OrganizationsPage() {
  const access = await requireDashboardRole(["owner", "admin", "viewer"]);
  if (!access.ok) redirect("/sign-in");

  return (
    <DashboardShell role={access.role} userLabel={access.session.user.name || access.session.user.email || "DS"} current="organizations">
      <OrganizationManager role={access.role} />
      <footer className="footer">
        <span>DataShield · Open-source privacy infrastructure</span>
        <span>Keep credentials on trusted servers only.</span>
      </footer>
    </DashboardShell>
  );
}
