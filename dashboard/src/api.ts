import type { GatewayStats, SecurityEvent, TenantPolicy } from "./types";

/**
 * Base URL for the FastAPI Management Plane.
 * Uses VITE_API_BASE_URL when configured, defaulting to localhost:8000 for local dev.
 */
const API_BASE = import.meta.env.VITE_API_BASE_URL || "http://localhost:8000";

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...(init?.headers || {}) },
    ...init,
  });
  if (!res.ok) {
    const detail = await res.text();
    throw new Error(`API ${res.status}: ${detail}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  getStats: () => requestJson<GatewayStats>("/api/v1/stats"),
  getEvents: (blockedOnly = false) =>
    requestJson<SecurityEvent[]>(`/api/v1/events?limit=50&blocked_only=${blockedOnly}`),
  getTenants: () => requestJson<TenantPolicy[]>("/api/v1/tenants"),
  createTenant: (payload: { name: string; upstream_url: string; rate_limit_rpm: number }) =>
    requestJson<TenantPolicy & { api_key: string }>("/api/v1/tenants", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateTenantPolicy: (tenantId: string, patch: Partial<TenantPolicy>) =>
    requestJson<TenantPolicy>(`/api/v1/tenants/${tenantId}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  simulateTraffic: () =>
    requestJson<{ simulated_total: number; blocked: number; allowed: number }>(
      "/api/v1/simulate",
      { method: "POST" }
    ),
};
