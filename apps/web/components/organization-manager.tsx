"use client";

import { useEffect, useState, type FormEvent } from "react";
import { OrganizationUsage } from "@/components/organization-usage";

type DashboardRole = "owner" | "admin" | "viewer";
type Organization = {
  id: string;
  name: string;
  slug: string;
  status: "active" | "suspended";
  created_at: string;
};
type APIKeyMetadata = {
  id: string;
  name: string;
  key_prefix: string;
  scopes: Array<"inspect" | "anonymize">;
  is_active: boolean;
  created_at: string;
  expires_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
};
type IssuedKey = {
  id: string;
  name: string;
  api_key: string;
  key_prefix: string;
  scopes: Array<"inspect" | "anonymize">;
  warning: string;
};

async function readResponse(response: Response) {
  let data: unknown;
  try {
    data = await response.json();
  } catch {
    throw new Error("The dashboard received an unreadable response.");
  }
  if (!response.ok) {
    const message =
      typeof data === "object" &&
      data !== null &&
      "error" in data &&
      typeof data.error === "string"
        ? data.error
        : "The request could not be completed.";
    throw new Error(message);
  }
  return data;
}

function formatDate(value: string | null) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

function getKeyStatus(key: APIKeyMetadata) {
  if (!key.is_active || key.revoked_at) return "revoked";
  if (key.expires_at && Date.parse(key.expires_at) <= Date.now()) return "expired";
  return "active";
}

export function OrganizationManager({ role }: { role: DashboardRole }) {
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [organizationName, setOrganizationName] = useState("");
  const [organizationSlug, setOrganizationSlug] = useState("");
  const [creatingOrganization, setCreatingOrganization] = useState(false);
  const [organizationMessage, setOrganizationMessage] = useState("");

  const [selectedOrganizationId, setSelectedOrganizationId] = useState("");
  const [keys, setKeys] = useState<APIKeyMetadata[]>([]);
  const [keysLoading, setKeysLoading] = useState(false);
  const [keysError, setKeysError] = useState("");
  const [keyName, setKeyName] = useState("");
  const [keyScopes, setKeyScopes] = useState<Array<"inspect" | "anonymize">>(["inspect", "anonymize"]);
  const [keyExpiry, setKeyExpiry] = useState("");
  const [issuingKey, setIssuingKey] = useState(false);
  const [issuedKey, setIssuedKey] = useState<IssuedKey | null>(null);
  const [copied, setCopied] = useState(false);
  const [keyMessage, setKeyMessage] = useState("");

  const canCreateOrganizations = role === "owner";
  const canManageKeys = role === "owner" || role === "admin";
  const selectedOrganization = organizations.find((item) => item.id === selectedOrganizationId);

  async function loadOrganizations() {
    setLoading(true);
    setLoadError("");
    try {
      const response = await fetch("/api/dashboard/organizations", {
        method: "GET",
        cache: "no-store",
        credentials: "same-origin",
      });
      const data = await readResponse(response);
      if (!Array.isArray(data)) throw new Error("The organization list has an invalid format.");
      setOrganizations(data as Organization[]);
    } catch (error) {
      setLoadError(error instanceof Error ? error.message : "Could not load organizations.");
    } finally {
      setLoading(false);
    }
  }

  async function loadKeys(organizationId: string) {
    setKeysLoading(true);
    setKeysError("");
    setKeys([]);
    try {
      const response = await fetch(
        `/api/dashboard/organizations/${organizationId}/keys`,
        { method: "GET", cache: "no-store", credentials: "same-origin" },
      );
      const data = await readResponse(response);
      if (!Array.isArray(data)) throw new Error("The API key list has an invalid format.");
      setKeys(data as APIKeyMetadata[]);
    } catch (error) {
      setKeysError(error instanceof Error ? error.message : "Could not load API keys.");
    } finally {
      setKeysLoading(false);
    }
  }

  useEffect(() => {
    void loadOrganizations();
  }, []);

  async function createOrganization(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setCreatingOrganization(true);
    setOrganizationMessage("");
    try {
      const response = await fetch("/api/dashboard/organizations", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: organizationName, slug: organizationSlug }),
      });
      const data = (await readResponse(response)) as Organization;
      setOrganizations((current) => [data, ...current.filter((item) => item.id !== data.id)]);
      setOrganizationName("");
      setOrganizationSlug("");
      setOrganizationMessage("Organization created.");
      setSelectedOrganizationId(data.id);
      setIssuedKey(null);
      setCopied(false);
      await loadKeys(data.id);
    } catch (error) {
      setOrganizationMessage(error instanceof Error ? error.message : "Could not create organization.");
    } finally {
      setCreatingOrganization(false);
    }
  }

  async function issueKey(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedOrganizationId || keyScopes.length === 0) return;
    setIssuingKey(true);
    setKeyMessage("");
    setIssuedKey(null);
    setCopied(false);
    try {
      const body: {
        name: string;
        scopes: Array<"inspect" | "anonymize">;
        expires_at?: string;
      } = { name: keyName, scopes: keyScopes };
      if (keyExpiry) body.expires_at = new Date(keyExpiry).toISOString();

      const response = await fetch(
        `/api/dashboard/organizations/${selectedOrganizationId}/keys`,
        {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        },
      );
      const data = (await readResponse(response)) as IssuedKey;
      setIssuedKey(data);
      setKeyName("");
      setKeyExpiry("");
      setKeyMessage("API key created. Copy it now; it cannot be retrieved later.");
      await loadKeys(selectedOrganizationId);
    } catch (error) {
      setKeyMessage(error instanceof Error ? error.message : "Could not issue API key.");
    } finally {
      setIssuingKey(false);
    }
  }

  async function revokeKey(keyId: string) {
    if (!window.confirm("Revoke this API key? Applications using it will stop working immediately.")) return;
    setKeyMessage("");
    try {
      const response = await fetch(`/api/dashboard/keys/${keyId}`, {
        method: "DELETE",
        credentials: "same-origin",
      });
      await readResponse(response);
      setKeyMessage("API key revoked.");
      if (selectedOrganizationId) await loadKeys(selectedOrganizationId);
    } catch (error) {
      setKeyMessage(error instanceof Error ? error.message : "Could not revoke API key.");
    }
  }

  async function copyIssuedKey() {
    if (!issuedKey) return;
    try {
      await navigator.clipboard.writeText(issuedKey.api_key);
      setCopied(true);
    } catch {
      setKeyMessage("Clipboard access is unavailable. Select and copy the key manually.");
    }
  }

  function toggleScope(scope: "inspect" | "anonymize", checked: boolean) {
    setKeyScopes((current) =>
      checked ? [...current, scope] : current.filter((item) => item !== scope),
    );
  }

  return (
    <div className="organization-manager">
      <div className="welcome-row">
        <div>
          <div className="eyebrow">WORKSPACE ADMINISTRATION</div>
          <h1>Organizations</h1>
          <p className="welcome-copy">Manage workspaces and their API credentials. Raw keys are never shown again after issuance.</p>
        </div>
        <button className="secondary-button" type="button" onClick={() => void loadOrganizations()} disabled={loading}>
          Refresh
        </button>
      </div>

      {loadError && <div className="manager-alert error" role="alert">{loadError}</div>}
      {organizationMessage && <div className="manager-alert" role="status">{organizationMessage}</div>}

      {canCreateOrganizations && (
        <section className="panel-card manager-card">
          <div className="panel-title">
            <div><h2>Create an organization</h2><p>Each organization is an isolated API tenant.</p></div>
            <span className="step-count">OWNER ACCESS</span>
          </div>
          <form className="manager-form organization-form" onSubmit={createOrganization}>
            <label>
              Organization name
              <input value={organizationName} onChange={(event) => setOrganizationName(event.target.value)} maxLength={160} required placeholder="Acme Incorporated" />
            </label>
            <label>
              URL slug
              <input value={organizationSlug} onChange={(event) => setOrganizationSlug(event.target.value)} minLength={2} maxLength={80} pattern="[a-z0-9]+(?:-[a-z0-9]+)*" required placeholder="acme-inc" />
            </label>
            <button className="primary-button" type="submit" disabled={creatingOrganization}>
              {creatingOrganization ? "Creating…" : "Create organization"}
            </button>
          </form>
        </section>
      )}

      <section className="panel-card manager-card">
        <div className="panel-title">
          <div><h2>Organization directory</h2><p>{organizations.length} organizations currently returned (maximum 50 per request).</p></div>
          <span className="step-count">{role.toUpperCase()} ROLE</span>
        </div>
        {loading ? (
          <div className="manager-empty">Loading organizations…</div>
        ) : organizations.length === 0 ? (
          <div className="manager-empty">No organizations found. {canCreateOrganizations ? "Create the first organization above." : "Ask an owner to create an organization."}</div>
        ) : (
          <div className="manager-table-wrap">
            <table className="manager-table">
              <thead><tr><th>Organization</th><th>Slug</th><th>Status</th><th>Created</th><th /></tr></thead>
              <tbody>
                {organizations.map((organization) => (
                  <tr key={organization.id}>
                    <td><strong>{organization.name}</strong><small>{organization.id}</small></td>
                    <td><code>{organization.slug}</code></td>
                    <td><span className={organization.status === "active" ? "status-tag active" : "status-tag"}>{organization.status}</span></td>
                    <td>{formatDate(organization.created_at)}</td>
                    <td><button className="table-action" type="button" onClick={() => {
                      setSelectedOrganizationId(organization.id);
                      setIssuedKey(null);
                      setCopied(false);
                      void loadKeys(organization.id);
                    }}>Manage keys</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {selectedOrganization && <OrganizationUsage organizationId={selectedOrganization.id} />}

      {selectedOrganization && (
        <section className="panel-card manager-card" id="api-keys">
          <div className="panel-title">
            <div><h2>API keys · {selectedOrganization.name}</h2><p>Only key prefixes and operational metadata are retained in this list.</p></div>
            <button className="text-button" type="button" onClick={() => void loadKeys(selectedOrganization.id)} disabled={keysLoading}>Refresh keys</button>
          </div>

          {canManageKeys && (
            <form className="manager-form key-form" onSubmit={issueKey}>
              <label>
                Key name
                <input value={keyName} onChange={(event) => setKeyName(event.target.value)} maxLength={100} required placeholder="Production backend" />
              </label>
              <label>
                Expiry (optional)
                <input type="datetime-local" value={keyExpiry} onChange={(event) => setKeyExpiry(event.target.value)} />
              </label>
              <fieldset>
                <legend>Permissions</legend>
                <label className="scope-option"><input type="checkbox" checked={keyScopes.includes("inspect")} onChange={(event) => toggleScope("inspect", event.target.checked)} /> Inspect</label>
                <label className="scope-option"><input type="checkbox" checked={keyScopes.includes("anonymize")} onChange={(event) => toggleScope("anonymize", event.target.checked)} /> Anonymize</label>
              </fieldset>
              <button className="primary-button" type="submit" disabled={issuingKey || keyScopes.length === 0}>
                {issuingKey ? "Issuing…" : "Issue API key"}
              </button>
            </form>
          )}

          {keyMessage && <div className="manager-alert" role="status">{keyMessage}</div>}

          {issuedKey && (
            <div className="issued-key-panel">
              <div><strong>New API key — copy it now</strong><p>{issuedKey.warning} This secret is not stored in browser storage or shown in the key directory.</p></div>
              <input aria-label="New API key" readOnly value={issuedKey.api_key} onFocus={(event) => event.currentTarget.select()} />
              <div className="issued-key-actions">
                <button className="primary-button" type="button" onClick={() => void copyIssuedKey()}>{copied ? "Copied" : "Copy API key"}</button>
                <button className="secondary-button" type="button" onClick={() => { setIssuedKey(null); setCopied(false); }}>I've stored it</button>
              </div>
            </div>
          )}

          {keysError && <div className="manager-alert error" role="alert">{keysError}</div>}
          {keysLoading ? (
            <div className="manager-empty">Loading API keys…</div>
          ) : keys.length === 0 ? (
            <div className="manager-empty">No API keys found for this organization.</div>
          ) : (
            <div className="manager-table-wrap">
              <table className="manager-table">
                <thead><tr><th>Key</th><th>Scopes</th><th>Last used</th><th>Expires</th><th>Status</th><th /></tr></thead>
                <tbody>
                  {keys.map((key) => (
                    <tr key={key.id}>
                      <td><strong>{key.name}</strong><small>{key.key_prefix}…</small></td>
                      <td>{key.scopes.join(", ")}</td>
                      <td>{formatDate(key.last_used_at)}</td>
                      <td>{formatDate(key.expires_at)}</td>
                      <td><span className={getKeyStatus(key) === "active" ? "status-tag active" : "status-tag"}>{getKeyStatus(key)}</span></td>
                      <td>{canManageKeys && key.is_active && !key.revoked_at && <button className="table-action danger" type="button" onClick={() => void revokeKey(key.id)}>Revoke</button>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      <p className="manager-footnote">DataShield detection is best-effort. Keep API keys on trusted servers, rotate them if exposed, and never send them to browser or mobile clients.</p>
    </div>
  );
}
