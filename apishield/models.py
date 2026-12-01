from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class TenantPolicy:
    """Per-tenant WAF & rate-limiting configuration stored in the database."""

    tenant_id: str
    name: str
    api_key_hash: str
    upstream_url: str
    rate_limit_rpm: int = 120
    block_sqli: bool = True
    block_xss: bool = True
    block_ssrf: bool = True
    block_path_traversal: bool = True
    block_jwt_alg_none: bool = True
    enabled: bool = True


@dataclass
class SecurityFinding:
    """Represents a single detected attack vector within an inspected HTTP request."""

    rule_id: str
    category: str  # SQLI, XSS, SSRF, PATH_TRAVERSAL, JWT_ABUSE
    mitre_id: str
    severity: str  # CRITICAL, HIGH, MEDIUM
    location: str  # query, body, header, path
    matched_snippet: str
    description: str


@dataclass
class InspectionResult:
    """Outcome of running an incoming HTTP request through the WAF inspection pipeline."""

    blocked: bool
    findings: list[SecurityFinding] = field(default_factory=list)
    latency_ms: float = 0.0
    inspected_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "blocked": self.blocked,
            "latency_ms": round(self.latency_ms, 3),
            "inspected_at": self.inspected_at,
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "category": f.category,
                    "mitre_id": f.mitre_id,
                    "severity": f.severity,
                    "location": f.location,
                    "matched_snippet": f.matched_snippet,
                    "description": f.description,
                }
                for f in self.findings
            ],
        }