import { redirect } from "next/navigation";
import { requireDashboardRole } from "@/lib/authorization";

const navigation = [
  { label: "Overview", href: "/", active: true },
  { label: "Organizations", href: "/organizations" },
  { label: "API playground", href: "/#playground" },
  { label: "API keys", href: "/organizations#api-keys" },
  { label: "Policies", href: "/#policies" },
  { label: "Activity", href: "/#activity" },
];

const capabilities = [
  { number: "01", title: "Inspect sensitive data", description: "Find likely personal information and secrets before text leaves your application." },
  { number: "02", title: "Anonymize text", description: "Replace detected spans with clear placeholders while preserving the surrounding text." },
  { number: "03", title: "Integrate with your stack", description: "Use the Python or TypeScript SDK, or call the versioned HTTP API directly." },
];

export default async function Home() {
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
              {item.label === "API keys" && <span className="nav-soon">SETUP</span>}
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

      <section className="main-panel" id="overview">
        <header className="topbar">
          <div className="breadcrumb">Workspace <span>/</span> Overview</div>
          <div className="topbar-right"><span className="environment-pill">{access.role.toUpperCase()}</span><span className="avatar" aria-label={access.session.user.email}>{access.session.user.name?.slice(0, 2).toUpperCase() || "DS"}</span></div>
        </header>

        <div className="content">
          <div className="welcome-row">
            <div>
              <div className="eyebrow">PRIVACY INFRASTRUCTURE FOR DEVELOPERS</div>
              <h1>Good afternoon.</h1>
              <p className="welcome-copy">Your control centre for protecting sensitive data across applications and AI workflows.</p>
            </div>
            <a className="primary-button" href="https://github.com/Trevorcohen16/DataShield/blob/main/docs/API.md">Read API guide <span>↗</span></a>
          </div>

          <div className="notice" role="status">
            <span className="notice-icon">i</span>
            <div><strong>Your workspace is not connected yet</strong><p>This dashboard is the initial interface foundation. Connect the API and configure an organization before live usage, keys, or activity can appear here.</p></div>
            <a href="https://github.com/Trevorcohen16/DataShield/blob/main/docs/SECURITY_CONFIGURATION.md">Setup guide <span>↗</span></a>
          </div>

          <div className="section-heading"><div><h2>Workspace overview</h2><p>Live metrics will appear after the backend is connected.</p></div><span className="muted-label">NO LIVE DATA</span></div>
          <div className="metric-grid">
            <article className="metric-card"><div className="metric-top"><span>Requests processed</span><span className="metric-icon">↗</span></div><strong>—</strong><small>Awaiting API connection</small></article>
            <article className="metric-card"><div className="metric-top"><span>Findings detected</span><span className="metric-icon">⌕</span></div><strong>—</strong><small>Awaiting API connection</small></article>
            <article className="metric-card"><div className="metric-top"><span>Active API keys</span><span className="metric-icon">⌘</span></div><strong>—</strong><small>Awaiting organization setup</small></article>
            <article className="metric-card"><div className="metric-top"><span>Protection status</span><span className="metric-icon">◇</span></div><strong className="metric-state">Not connected</strong><small>No production environment linked</small></article>
          </div>

          <div className="lower-grid">
            <section className="panel-card" id="playground">
              <div className="panel-title"><div><h2>Get started</h2><p>Connect your application to DataShield.</p></div><span className="step-count">3 STEPS</span></div>
              <div className="steps">
                <div className="step"><span className="step-number done">1</span><div><strong>Run the API locally</strong><p>Start the FastAPI service and its database dependencies.</p><a href="https://github.com/Trevorcohen16/DataShield/blob/main/README.md">View installation instructions ↗</a></div></div>
                <div className="step"><span className="step-number">2</span><div><strong>Configure an organization</strong><p>Apply database migrations, configure the bootstrap admin credential, and create your first organization.</p><a href="https://github.com/Trevorcohen16/DataShield/blob/main/docs/MULTI_TENANT_SECURITY.md">Read tenant setup ↗</a></div></div>
                <div className="step"><span className="step-number">3</span><div><strong>Make your first protected request</strong><p>Use a server-side API key with the Python or TypeScript SDK.</p><a href="https://github.com/Trevorcohen16/DataShield/tree/main/packages">Explore SDK packages ↗</a></div></div>
              </div>
            </section>

            <section className="panel-card" id="api-keys">
              <div className="panel-title"><div><h2>Security checklist</h2><p>Before connecting a real application.</p></div><span className="shield-icon">◇</span></div>
              <ul className="check-list">
                <li><span className="check pending">!</span><div><strong>Database migrations</strong><small>Not confirmed on a live database</small></div></li>
                <li><span className="check pending">!</span><div><strong>Admin credential</strong><small>Configure in your deployment secrets</small></div></li>
                <li><span className="check pending">!</span><div><strong>HTTPS and network controls</strong><small>Required before public exposure</small></div></li>
                <li><span className="check pending">!</span><div><strong>Shared rate limiting</strong><small>Redis or gateway limits still required</small></div></li>
              </ul>
              <a className="text-link" href="https://github.com/Trevorcohen16/DataShield/blob/main/docs/SECURITY_CONFIGURATION.md">Review security configuration ↗</a>
            </section>
          </div>

          <section className="capabilities" id="policies">
            <div className="section-heading"><div><h2>What DataShield does</h2><p>A focused privacy layer that fits into your existing architecture.</p></div></div>
            <div className="capability-grid">
              {capabilities.map((item) => <article className="capability-card" key={item.number}><span>{item.number}</span><h3>{item.title}</h3><p>{item.description}</p></article>)}
            </div>
          </section>

          <footer className="footer" id="activity"><span>DataShield <span className="footer-dot">·</span> Open-source privacy infrastructure</span><span>Detection is best-effort. Always review critical results.</span></footer>
        </div>
      </section>
    </main>
  );
}
