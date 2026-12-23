import { redirect } from "next/navigation";
import { ActivityFeed } from "@/components/activity-feed";
import { DashboardShell } from "@/components/dashboard-shell";
import { requireDashboardRole } from "@/lib/authorization";

export default async function ActivityPage() {
  const access = await requireDashboardRole(["owner", "admin", "viewer"]);
  if (!access.ok) redirect("/sign-in");

  return (
    <DashboardShell role={access.role} userLabel={access.session.user.name || access.session.user.email || "DS"} current="activity">
      <ActivityFeed />
      <footer className="footer">
        <span>DataShield · Open-source privacy infrastructure</span>
        <span>Audit metadata excludes submitted privacy text and credentials.</span>
      </footer>
    </DashboardShell>
  );
}
