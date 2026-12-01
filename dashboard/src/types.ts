/**
 * Domain models mirroring the FastAPI Management Plane JSON schemas.
 * Keeping strict TypeScript interfaces prevents runtime shape mismatches
 * between backend telemetry payloads and frontend SOC components.
 */

export interface SecurityFinding {
  rule_id: string;
  category: "SQLI" | "XSS" | "SSRF" | "PATH_TRAVERSAL" | "JWT_ABUSE" | "RATE_LIMIT" | string;
  mitre_id: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | string;
  location: string;
  matched_snippet: string;
  description: string;
}

export interface SecurityEvent {
  event_id: string;
  tenant_id: string;
  client_ip: string;
  method: string;
  path: string;
  status_code: number;
  blocked: boolean;
  latency_ms: number;
  findings: SecurityFinding[];
  created_at: string;
}

export interface TenantPolicy {
  tenant_id: string;
  name: string;
  upstream_url: string;
  rate_limit_rpm: number;
  block_sqli: boolean;
  block_xss: boolean;
  block_ssrf: boolean;
  block_path_traversal: boolean;
  block_jwt_alg_none: boolean;
  enabled: boolean;
}

export interface GatewayStats {
  total_requests: number;
  blocked_requests: number;
  allowed_requests: number;
  avg_latency_ms: number;
  attacks_by_category: Record<string, number>;
}
