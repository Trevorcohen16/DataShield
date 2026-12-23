"use client";

import { useState, type ReactNode } from "react";

type Role = "owner" | "admin" | "viewer";
const links = [
  { label: "Overview", href: "/", icon: "◫" },
  { label: "Organizations", href: "/organizations", icon: "▦" },
  { label: "Activity log", href: "/activity", icon: "◷" },
  { label: "API documentation", href: "https://github.com/Trevorcohen16/DataShield/blob/main/docs/API.md", icon: "⌘", external: true },
];

export function DashboardShell({
  children, role, userLabel, current,
}: {
  children: ReactNode; role: Role; userLabel: string; current: "overview" | "organizations" | "activity";
}) {
  const [menuOpen, setMenuOpen] = useState(false);
  return (
    <div className="ds-shell">
      <aside className={menuOpen ? "ds-sidebar is-open" : "ds-sidebar"}>
        <a className="ds-brand" href="/" aria-label="DataShield overview">
          <span className="ds-brand-mark">D</span>
          <span><strong>DataShield</strong><small>PRIVACY PLATFORM</small></span>
        </a>
        <div className="ds-nav-caption">WORKSPACE</div>
        <nav className="ds-nav" aria-label="Main navigation">
          {links.map((item) => {
            const active = !item.external && (
              (current === "overview" && item.href === "/") ||
              (current === "organizations" && item.href === "/organizations") ||
              (current === "activity" && item.href === "/activity")
            );
            return <a key={item.label} href={item.href}
              target={item.external ? "_blank" : undefined}
              rel={item.external ? "noreferrer" : undefined}
              className={active ? "ds-nav-link active" : "ds-nav-link"}
              onClick={() => setMenuOpen(false)}>
              <span className="ds-nav-icon" aria-hidden="true">{item.icon}</span><span>{item.label}</span>
              {item.external && <span className="ds-external">↗</span>}
            </a>;
          })}
        </nav>
        <div className="ds-sidebar-bottom">
          <div className="ds-secure-indicator"><span /> <div><strong>Workspace secured</strong><small>Authenticated session</small></div></div>
          <a href="https://github.com/Trevorcohen16/DataShield" target="_blank" rel="noreferrer" className="ds-github-link">GitHub repository ↗</a>
        </div>
      </aside>
      {menuOpen && <button className="ds-backdrop" aria-label="Close navigation" onClick={() => setMenuOpen(false)} />}
      <div className="ds-main">
        <header className="ds-topbar">
          <button className="ds-menu-toggle" onClick={() => setMenuOpen(!menuOpen)} aria-expanded={menuOpen} aria-label="Toggle navigation">
            <span /><span /><span />
          </button>
          <div className="ds-breadcrumb"><span>Workspace</span><b>/</b>{current === "overview" ? "Overview" : current === "organizations" ? "Organizations" : "Activity"}</div>
          <div className="ds-user"><span className="ds-role">{role}</span><span className="ds-avatar">{userLabel.slice(0,2).toUpperCase() || "DS"}</span></div>
        </header>
        <main className="ds-content">{children}</main>
      </div>
    </div>
  );
}
