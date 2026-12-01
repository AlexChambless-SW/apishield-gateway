from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from apishield.models import InspectionResult, TenantPolicy


def hash_api_key(raw_key: str) -> str:
    """
    Compute a cryptographic SHA-256 hex digest of a raw tenant API key.

    Security Rationale:
        Storing raw API keys in the database creates a high-severity credential
        exposure risk if the database file or a SQL backup is compromised.
        By hashing keys on creation and comparing SHA-256 digests during request
        authentication, plaintext secrets are never persisted at rest.
    """
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


class Database:
    """
    SQLite persistence layer managing multi-tenant WAF configurations and SOC telemetry.

    Design Notes:
        - Uses parameterized SQL queries (`?` placeholders) exclusively to prevent
          second-order SQL injection inside the gateway management plane.
        - Enforces foreign-key constraints (`PRAGMA foreign_keys = ON`) so deleting
          a tenant cleanly cascades to its recorded telemetry events.
        - Indexes `(tenant_id, created_at DESC)` to keep dashboard event queries fast.
    """

    def __init__(self, db_path: str | Path = "apishield.db") -> None:
        """Initialize the database file path and ensure required tables/indexes exist."""
        self.db_path = str(db_path)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        """Open a SQLite connection with dictionary-style row access and foreign keys enabled."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_schema(self) -> None:
        """Create the normalized `tenants` and `security_events` tables on startup."""
        with self._connect() as conn:
            conn.executescript(
                """
                -- Stores per-tenant upstream routing targets, rate limits, and WAF toggles
                CREATE TABLE IF NOT EXISTS tenants (
                    tenant_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    api_key_hash TEXT UNIQUE NOT NULL,
                    upstream_url TEXT NOT NULL,
                    rate_limit_rpm INTEGER NOT NULL DEFAULT 120,
                    block_sqli INTEGER NOT NULL DEFAULT 1,
                    block_xss INTEGER NOT NULL DEFAULT 1,
                    block_ssrf INTEGER NOT NULL DEFAULT 1,
                    block_path_traversal INTEGER NOT NULL DEFAULT 1,
                    block_jwt_alg_none INTEGER NOT NULL DEFAULT 1,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                -- Stores every inspected proxy transaction (both blocked attacks and clean traffic)
                CREATE TABLE IF NOT EXISTS security_events (
                    event_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    blocked INTEGER NOT NULL,
                    latency_ms REAL NOT NULL,
                    findings_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );

                -- Composite index accelerating reverse-chronological SOC feed queries per tenant
                CREATE INDEX IF NOT EXISTS idx_events_tenant_created
                ON security_events (tenant_id, created_at DESC);
                """
            )

    def create_tenant(
        self,
        name: str,
        upstream_url: str,
        rate_limit_rpm: int = 120,
        raw_api_key: str | None = None,
    ) -> tuple[TenantPolicy, str]:
        """
        Provision a new API tenant with a CSPRNG-generated `apishield_` API key.

        Returns:
            A `(TenantPolicy, raw_api_key)` tuple. The raw secret key is returned
            to the caller exactly once upon provisioning and is never stored in plaintext.
        """
        # Generate a collision-resistant public identifier and a 192-bit URL-safe secret key
        tenant_id = f"ten_{uuid.uuid4().hex[:12]}"
        secret_key = raw_api_key or f"apishield_{secrets.token_urlsafe(24)}"
        key_digest = hash_api_key(secret_key)
        clean_upstream = upstream_url.rstrip("/")
        now = datetime.now(timezone.utc).isoformat()

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO tenants (
                    tenant_id, name, api_key_hash, upstream_url, rate_limit_rpm, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (tenant_id, name, key_digest, clean_upstream, rate_limit_rpm, now),
            )

        policy = TenantPolicy(
            tenant_id=tenant_id,
            name=name,
            api_key_hash=key_digest,
            upstream_url=clean_upstream,
            rate_limit_rpm=rate_limit_rpm,
        )
        return policy, secret_key

    def _row_to_policy(self, row: sqlite3.Row) -> TenantPolicy:
        """Convert a SQLite database row into a strongly-typed `TenantPolicy` domain object."""
        return TenantPolicy(
            tenant_id=row["tenant_id"],
            name=row["name"],
            api_key_hash=row["api_key_hash"],
            upstream_url=row["upstream_url"],
            rate_limit_rpm=row["rate_limit_rpm"],
            block_sqli=bool(row["block_sqli"]),
            block_xss=bool(row["block_xss"]),
            block_ssrf=bool(row["block_ssrf"]),
            block_path_traversal=bool(row["block_path_traversal"]),
            block_jwt_alg_none=bool(row["block_jwt_alg_none"]),
            enabled=bool(row["enabled"]),
        )

    def get_tenant_by_api_key(self, raw_api_key: str) -> TenantPolicy | None:
        """
        Authenticate an incoming `X-API-Key` header by hashing it and querying `api_key_hash`.
        Returns `None` if no matching tenant exists.
        """
        digest = hash_api_key(raw_api_key)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM tenants WHERE api_key_hash = ?", (digest,)
            ).fetchone()
        return self._row_to_policy(row) if row else None

    def get_tenant(self, tenant_id: str) -> TenantPolicy | None:
        """Fetch a single tenant configuration by its public `tenant_id`."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM tenants WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()
        return self._row_to_policy(row) if row else None

    def list_tenants(self) -> list[TenantPolicy]:
        """Return all registered tenants sorted from newest to oldest."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM tenants ORDER BY created_at DESC"
            ).fetchall()
        return [self._row_to_policy(r) for r in rows]

    def update_tenant_policy(self, tenant_id: str, updates: dict[str, Any]) -> TenantPolicy | None:
        """
        Dynamically update a tenant's WAF rule toggles, rate limit, or upstream URL.

        Security Rationale:
            Column names are strictly validated against an explicit allowlist (`allowed_fields`)
            before constructing the `SET` clause, guaranteeing zero SQL injection surface
            even if unexpected keys reach the dictionary.
        """
        allowed_fields = {
            "upstream_url",
            "rate_limit_rpm",
            "block_sqli",
            "block_xss",
            "block_ssrf",
            "block_path_traversal",
            "block_jwt_alg_none",
            "enabled",
        }
        filtered = {k: v for k, v in updates.items() if k in allowed_fields and v is not None}
        if not filtered:
            return self.get_tenant(tenant_id)

        set_clauses: list[str] = []
        values: list[Any] = []
        for col, val in filtered.items():
            set_clauses.append(f"{col} = ?")
            # Normalize upstream URLs and convert Python booleans to SQLite integers (0/1)
            if col == "upstream_url" and isinstance(val, str):
                values.append(val.rstrip("/"))
            elif isinstance(val, bool):
                values.append(int(val))
            else:
                values.append(val)
        values.append(tenant_id)

        with self._connect() as conn:
            conn.execute(
                f"UPDATE tenants SET {', '.join(set_clauses)} WHERE tenant_id = ?",
                values,
            )
        return self.get_tenant(tenant_id)

    def record_event(
        self,
        tenant_id: str,
        client_ip: str,
        method: str,
        path: str,
        status_code: int,
        result: InspectionResult,
    ) -> str:
        """
        Persist an audited HTTP gateway transaction and any matched WAF findings.
        Returns the generated `event_id` so blocked responses can include a correlation ID.
        """
        event_id = f"evt_{uuid.uuid4().hex[:14]}"
        findings_blob = json.dumps(result.to_dict()["findings"])

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO security_events (
                    event_id, tenant_id, client_ip, method, path,
                    status_code, blocked, latency_ms, findings_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    tenant_id,
                    client_ip,
                    method,
                    path,
                    status_code,
                    int(result.blocked),
                    round(result.latency_ms, 3),
                    findings_blob,
                    result.inspected_at,
                ),
            )
        return event_id

    def list_events(self, limit: int = 50, blocked_only: bool = False) -> list[dict[str, Any]]:
        """Retrieve recent gateway telemetry events, optionally filtered to blocked attacks only."""
        query = "SELECT * FROM security_events"
        params: list[Any] = []
        if blocked_only:
            query += " WHERE blocked = 1"
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()

        events: list[dict[str, Any]] = []
        for r in rows:
            events.append(
                {
                    "event_id": r["event_id"],
                    "tenant_id": r["tenant_id"],
                    "client_ip": r["client_ip"],
                    "method": r["method"],
                    "path": r["path"],
                    "status_code": r["status_code"],
                    "blocked": bool(r["blocked"]),
                    "latency_ms": r["latency_ms"],
                    "findings": json.loads(r["findings_json"]),
                    "created_at": r["created_at"],
                }
            )
        return events

    def get_summary_stats(self) -> dict[str, Any]:
        """
        Compute high-level SOC KPIs across all tenants:
        total inspected requests, blocked attacks, allowed requests, average WAF latency,
        and a breakdown of blocked detections by attack category (SQLI, XSS, SSRF, etc.).
        """
        with self._connect() as conn:
            totals = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_requests,
                    COALESCE(SUM(blocked), 0) AS blocked_requests,
                    COALESCE(AVG(latency_ms), 0.0) AS avg_latency_ms
                FROM security_events
                """
            ).fetchone()
            blocked_rows = conn.execute(
                "SELECT findings_json FROM security_events WHERE blocked = 1"
            ).fetchall()

        category_counts: dict[str, int] = {}
        for row in blocked_rows:
            for finding in json.loads(row["findings_json"]):
                cat = finding.get("category", "UNKNOWN")
                category_counts[cat] = category_counts.get(cat, 0) + 1

        return {
            "total_requests": totals["total_requests"],
            "blocked_requests": totals["blocked_requests"],
            "allowed_requests": totals["total_requests"] - totals["blocked_requests"],
            "avg_latency_ms": round(float(totals["avg_latency_ms"]), 3),
            "attacks_by_category": category_counts,
        }