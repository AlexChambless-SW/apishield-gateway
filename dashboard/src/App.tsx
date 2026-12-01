import React, { useCallback, useEffect, useState } from "react";
import "./App.css";
import { api } from "./api";
import type { GatewayStats, SecurityEvent, TenantPolicy } from "./types";

/**
 * APIShield Live Security Operations Center (SOC) & Policy Console.
 *
 * Responsibilities:
 *  1. Polls FastAPI Management Plane endpoints (`/api/v1/stats`, `/api/v1/events`,
 *     `/api/v1/tenants`) every 3 seconds for real-time threat visibility.
 *  2. Allows security engineers to onboard multi-tenant upstream APIs and displays
 *     their generated `X-API-Key` secret once before it is hashed at rest.
 *  3. Provides live runtime toggles for individual WAF detectors (SQLi, XSS, SSRF,
 *     Path Traversal, JWT `alg:none`) via `PATCH /api/v1/tenants/{id}`.
 *  4. Includes a one-click attack wave simulator (`POST /api/v1/simulate`) to
 *     demonstrate inline blocking and MITRE ATT&CK attribution.
 */
export default function App() {
  // Telemetry & multi-tenant configuration state hydrated from FastAPI
  const [stats, setStats] = useState<GatewayStats | null>(null);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [tenants, setTenants] = useState<TenantPolicy[]>([]);

  // UI filter and connection diagnostic state
  const [blockedOnly, setBlockedOnly] = useState<boolean>(false);
  const [error, setError] = useState<string>("");

  // Controlled form state for onboarding a new API tenant
  const [newName, setNewName] = useState("");
  const [newUpstream, setNewUpstream] = useState("http://internal-service:8080");
  const [newRpm, setNewRpm] = useState(120);
  const [provisionedKey, setProvisionedKey] = useState<string | null>(null);

  /**
   * Fetch KPI aggregates, recent inspection logs, and active tenant policies
   * concurrently via `Promise.all` to minimize dashboard refresh latency.
   */
  const refreshAll = useCallback(async () => {
    try {
      const [s, e, t] = await Promise.all([
        api.getStats(),
        api.getEvents(blockedOnly),
        api.getTenants(),
      ]);
      setStats(s);
      setEvents(e);
      setTenants(t);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to connect to APIShield backend");
    }
  }, [blockedOnly]);

  /**
   * Establish a 3-second polling interval so SOC analysts see incoming attacks
   * and latency metrics update continuously without manual page reloads.
   */
  useEffect(() => {
    refreshAll();
    const timer = setInterval(refreshAll, 3000);
    return () => clearInterval(timer);
  }, [refreshAll]);

  /**
   * Submit the tenant onboarding form to `POST /api/v1/tenants`.
   * Captures the one-time plaintext `api_key` returned by the server so the
   * operator can copy it into their client headers.
   */
  const handleCreateTenant = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim()) return;
    try {
      const created = await api.createTenant({
        name: newName.trim(),
        upstream_url: newUpstream.trim(),
        rate_limit_rpm: newRpm,
      });
      setProvisionedKey(created.api_key);
      setNewName("");
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create tenant");
    }
  };

  /**
   * Flip an individual WAF detector boolean on a tenant policy in real time
   * via `PATCH /api/v1/tenants/{tenant_id}` and immediately refresh the UI.
   */
  const handleToggleRule = async (
    tenant: TenantPolicy,
    field: keyof Pick<
      TenantPolicy,
      "block_sqli" | "block_xss" | "block_ssrf" | "block_path_traversal" | "block_jwt_alg_none"
    >
  ) => {
    await api.updateTenantPolicy(tenant.tenant_id, { [field]: !tenant[field] });
    await refreshAll();
  };

  /**
   * Trigger a synthetic batch of clean API calls and OWASP/MITRE exploits
   * (`POST /api/v1/simulate`) to populate live telemetry on demand.
   */
  const handleSimulateWave = async () => {
    await api.simulateTraffic();
    await refreshAll();
  };

  return (
    <div className="container">
      {/* Top Header Bar: Branding + Manual Refresh & Attack Wave Simulator */}
      <header className="header">
        <div>
          <h1 className="title">🛡️ APIShield Gateway — Live SOC & WAF Console</h1>
          <p className="subtitle">
            Multi-Tenant Reverse Proxy, Inline OWASP/MITRE Payload Inspection & Rate-Limit Engine
          </p>
        </div>
        <div style={{ display: "flex", gap: "10px" }}>
          <button className="btn btn-secondary" onClick={refreshAll}>
            Refresh Feed
          </button>
          <button className="btn" onClick={handleSimulateWave}>
            ⚡ Simulate Attack Wave
          </button>
        </div>
      </header>

      {/* Surface backend connectivity warnings clearly if FastAPI is offline */}
      {error && (
        <div className="key-banner" style={{ borderColor: "#ef4444", color: "#fca5a5" }}>
          Backend Connection Notice: {error} (Ensure FastAPI is running on port 8000)
        </div>
      )}

      {/* Executive SOC KPI Summary Strip */}
      <section className="kpi-grid">
        <div className="card">
          <div className="kpi-label">Total Inspected Requests</div>
          <div className="kpi-value">{stats?.total_requests ?? 0}</div>
        </div>
        <div className="card">
          <div className="kpi-label">Blocked Attacks (403 / 429)</div>
          <div className="kpi-value" style={{ color: "var(--danger)" }}>
            {stats?.blocked_requests ?? 0}
          </div>
        </div>
        <div className="card">
          <div className="kpi-label">Clean Forwarded Traffic</div>
          <div className="kpi-value" style={{ color: "var(--success)" }}>
            {stats?.allowed_requests ?? 0}
          </div>
        </div>
        <div className="card">
          <div className="kpi-label">Mean WAF Latency</div>
          <div className="kpi-value" style={{ color: "var(--accent)" }}>
            {stats?.avg_latency_ms ?? 0} ms
          </div>
        </div>
      </section>

      {/* Main Split Workspace: Left = Tenant Policy Controls | Right = Live Event Stream */}
      <div className="grid-2">
        {/* Left Column: Multi-Tenant Onboarding & Live Rule Toggles */}
        <div className="card">
          <h2 className="section-title">Onboard Protected API Tenant</h2>
          <form className="form-row" onSubmit={handleCreateTenant}>
            <input
              placeholder="Service Name (e.g., Auth Service)"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              required
            />
            <input
              placeholder="Upstream URL (e.g., http://auth-api:8080)"
              value={newUpstream}
              onChange={(e) => setNewUpstream(e.target.value)}
              required
            />
            <input
              type="number"
              min={1}
              max={10000}
              value={newRpm}
              onChange={(e) => setNewRpm(Number(e.target.value))}
            />
            <button type="submit" className="btn">
              Provision Tenant & Generate Key
            </button>
          </form>

          {/* One-time display of raw X-API-Key (database stores only SHA-256 hash) */}
          {provisionedKey && (
            <div className="key-banner">
              <strong>One-Time Tenant X-API-Key (copy now — stored as SHA-256 hash):</strong>
              <br />
              <code>{provisionedKey}</code>
            </div>
          )}

          <h2 className="section-title" style={{ marginTop: "20px" }}>
            Active Tenant WAF Policies ({tenants.length})
          </h2>
          {tenants.map((t) => (
            <div key={t.tenant_id} className="tenant-item">
              <div style={{ display: "flex", justifyContent: "space-between" }}>
                <strong>{t.name}</strong>
                <span style={{ color: "var(--muted)", fontSize: "0.8rem" }}>
                  {t.rate_limit_rpm} RPM
                </span>
              </div>
              <div style={{ color: "var(--muted)", fontSize: "0.78rem", marginTop: "2px" }}>
                {t.tenant_id} → {t.upstream_url}
              </div>

              {/* Interactive WAF Detector Toggle Pills */}
              <div className="toggle-grid">
                {(
                  [
                    ["block_sqli", "SQLi"],
                    ["block_xss", "XSS"],
                    ["block_ssrf", "SSRF"],
                    ["block_path_traversal", "Traversal"],
                    ["block_jwt_alg_none", "JWT alg:none"],
                  ] as const
                ).map(([field, label]) => (
                  <button
                    key={field}
                    type="button"
                    className={`pill-toggle ${t[field] ? "active" : ""}`}
                    onClick={() => handleToggleRule(t, field)}
                  >
                    {t[field] ? `✓ ${label}` : `✕ ${label}`}
                  </button>
                ))}
              </div>
            </div>
          ))}
        </div>

        {/* Right Column: Live HTTP Security Inspection Telemetry Table */}
        <div className="card">
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              marginBottom: "14px",
            }}
          >
            <h2 className="section-title" style={{ margin: 0 }}>
              Live Inspection Telemetry Stream
            </h2>
            <label style={{ fontSize: "0.85rem", color: "var(--muted)", cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={blockedOnly}
                onChange={(e) => setBlockedOnly(e.target.checked)}
                style={{ marginRight: "6px" }}
              />
              Blocked attacks only
            </label>
          </div>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Verdict</th>
                  <th>Request</th>
                  <th>MITRE / Rule</th>
                  <th>Matched Payload Snippet</th>
                </tr>
              </thead>
              <tbody>
                {events.length === 0 ? (
                  <tr>
                    <td colSpan={4} style={{ color: "var(--muted)", textAlign: "center" }}>
                      No traffic recorded yet. Click "Simulate Attack Wave" above to test!
                    </td>
                  </tr>
                ) : (
                  events.map((ev) => (
                    <tr key={ev.event_id}>
                      <td>
                        <span
                          className={`badge ${
                            ev.blocked ? "badge-blocked" : "badge-allowed"
                          }`}
                        >
                          {ev.blocked ? `BLOCKED ${ev.status_code}` : `ALLOW ${ev.status_code}`}
                        </span>
                        <div style={{ color: "var(--muted)", fontSize: "0.72rem", marginTop: "4px" }}>
                          {ev.latency_ms} ms
                        </div>
                      </td>
                      <td>
                        <strong>{ev.method}</strong> {ev.path}
                        <div style={{ color: "var(--muted)", fontSize: "0.74rem" }}>
                          IP: {ev.client_ip}
                        </div>
                      </td>
                      <td>
                        {ev.findings.length === 0 ? (
                          <span style={{ color: "var(--muted)" }}>Clean</span>
                        ) : (
                          ev.findings.map((f, idx) => (
                            <div key={idx} style={{ marginBottom: "4px" }}>
                              <strong>{f.category}</strong> ({f.mitre_id})
                              <div style={{ color: "var(--muted)", fontSize: "0.74rem" }}>
                                {f.rule_id} • {f.location}
                              </div>
                            </div>
                          ))
                        )}
                      </td>
                      <td>
                        {ev.findings.map((f, idx) => (
                          <div key={idx}>
                            <span className="snippet">{f.matched_snippet}</span>
                          </div>
                        ))}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
