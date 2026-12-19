import { redirect } from "next/navigation";
import { ActivityFeed } from "@/components/activity-feed";
import { requireDashboardRole } from "@/lib/authorization";

const navigation = [
  { label: "Overview", href: "/" },
  { label: "Organizations", href: "/organizations" },
  { label: "API playground", href: "/#playground" },
  { label: "API keys", href: "/organizations#api-keys" },
  { label: "Policies", href: "/#policies" },
  { label: "Activity", href: "/activity", active: true },
];

export default async function ActivityPage() {
  const access = await requireDashboardRole(["owner", "admin", "viewer"]);
  if (!access.ok) redirect("/sign-in");

  return (
    <main className="app-frame">
      <aside className="sidebar">
        <a className="brand" href="/" aria-label="DataShield home">
          <span className="brand-mark">D</span>
          <span>DataShield<small>PRIVACY PLATFORM</small></span>
        </a>
        <div className="workspace-label">WORKSPACE</div>
        <nav className="side-nav" aria-label="Main navigation">
          {navigation.map((item) => (
            <a className={item.active ? "nav-link active" : "nav-link"} href={item.href} key={item.label}>
              <span className="nav-dot" />{item.label}
            </a>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="environment-card">
            <span className="status-dot" />
            <div><strong>Development workspace</strong><small>Not connected to a live API</small></div>
          </div>
          <a className="sidebar-link" href="https://github.com/Trevorcohen16/DataShield">GitHub repository <span>↗</span></a>
        </div>
      </aside>
      <section className="main-panel">
        <header className="topbar">
          <div className="breadcrumb">Workspace <span>/</span> Activity</div>
          <div className="topbar-right">
            <span className="environment-pill">{access.role.toUpperCase()}</span>
            <span className="avatar" aria-label={access.session.user.email}>
              {access.session.user.name?.slice(0, 2).toUpperCase() || "DS"}
            </span>
          </div>
        </header>
        <div className="content">
          <ActivityFeed />
          <footer className="footer">
            <span>DataShield <span className="footer-dot">·</span> Open-source privacy infrastructure</span>
            <span>Keep credentials on trusted servers only.</span>
          </footer>
        </div>
      </section>
    </main>
  );
}
