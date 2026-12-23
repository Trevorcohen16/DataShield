import { redirect } from "next/navigation";
import { DashboardShell } from "@/components/dashboard-shell";
import { requireDashboardRole } from "@/lib/authorization";

export default async function Home() {
  const access = await requireDashboardRole(["owner", "admin", "viewer"]);
  if (!access.ok) redirect("/sign-in");

  return (
    <DashboardShell role={access.role} userLabel={access.session.user.name || access.session.user.email || "DS"} current="overview">
      <div className="welcome-row">
        <div>
          <div className="eyebrow">PRIVACY INFRASTRUCTURE FOR DEVELOPERS</div>
          <h1>Your privacy control centre.</h1>
          <p className="welcome-copy">Protect sensitive information before it reaches external services, applications and AI workflows.</p>
        </div>
        <a className="primary-button" href="https://github.com/Trevorcohen16/DataShield/blob/main/docs/API.md" target="_blank" rel="noreferrer">Explore API guide <span>↗</span></a>
      </div>

      <section className="panel-card" style={{marginBottom:22}}>
        <div className="panel-title">
          <div><h2>Get your workspace running</h2><p>Start by creating an organization. Each organization gets isolated API credentials and usage reporting.</p></div>
          <span className="status-tag active">AUTHENTICATED</span>
        </div>
        <div className="capability-grid">
          <a className="capability-card" href="/organizations">
            <span>01 · WORKSPACE</span><h3>Create an organization</h3><p>Set up a tenant for a product, team or environment. Manage its lifecycle from one place.</p>
            <strong className="text-link">Open organizations →</strong>
          </a>
          <a className="capability-card" href="/organizations">
            <span>02 · CREDENTIALS</span><h3>Issue an API key</h3><p>Create scoped credentials for inspection and anonymization. The full key is shown only once.</p>
            <strong className="text-link">Manage API keys →</strong>
          </a>
          <a className="capability-card" href="/activity">
            <span>03 · GOVERNANCE</span><h3>Review activity</h3><p>Track administrative changes with a privacy-safe audit trail.</p>
            <strong className="text-link">View activity →</strong>
          </a>
        </div>
      </section>

      <div className="section-heading"><div><h2>DataShield capabilities</h2><p>A focused privacy layer designed to fit into your existing architecture.</p></div></div>
      <div className="capability-grid">
        <article className="capability-card"><span>DETECT</span><h3>Inspect sensitive data</h3><p>Identify likely personal information and secrets before text leaves your application.</p></article>
        <article className="capability-card"><span>PROTECT</span><h3>Anonymize text</h3><p>Replace detected spans with clear placeholders while preserving surrounding text.</p></article>
        <article className="capability-card"><span>INTEGRATE</span><h3>Developer-first API</h3><p>Integrate through versioned HTTP endpoints or the Python and TypeScript SDKs.</p></article>
      </div>
      <footer className="footer"><span>DataShield · Open-source privacy infrastructure</span><span>Detection is best-effort. Review critical results.</span></footer>
    </DashboardShell>
  );
}
