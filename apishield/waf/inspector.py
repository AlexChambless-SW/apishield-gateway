from __future__ import annotations

import base64
import json
import re
import time
import urllib.parse
from typing import Any

from apishield.models import InspectionResult, SecurityFinding, TenantPolicy

# Compiled detection patterns mapped to MITRE ATT&CK techniques
SQLI_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "WAF-SQLI-001",
        re.compile(r"(?i)(\bunion\b\s+(all\s+)?\bselect\b|\bselect\b.+\bfrom\b\s+information_schema)"),
        "UNION/Schema-enumeration SQL injection payload detected",
    ),
    (
        "WAF-SQLI-002",
        re.compile(r"(?i)('|\")\s*(or|and)\s+('?\d+'?\s*=\s*'?\d+'?|true|false)"),
        "Boolean-based authentication bypass SQL injection detected",
    ),
    (
        "WAF-SQLI-003",
        re.compile(r"(?i)(;\s*(drop|delete|insert|update|exec|xp_cmdshell)\b|\bsleep\(\d+\)|\bbenchmark\()"),
        "Stacked query or time-based blind SQL injection detected",
    ),
]

XSS_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "WAF-XSS-001",
        re.compile(r"(?i)<\s*script[^>]*>|javascript\s*:|on(error|load|mouseover|focus|click)\s*="),
        "Executable script tag or inline DOM event handler XSS payload detected",
    ),
    (
        "WAF-XSS-002",
        re.compile(r"(?i)(document\.cookie|document\.location|window\.location|eval\s*\()"),
        "DOM-based credential/session exfiltration sink detected",
    ),
]

SSRF_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "WAF-SSRF-001",
        re.compile(r"(?i)(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)"),
        "Cloud instance metadata service (IMDS) SSRF target detected",
    ),
    (
        "WAF-SSRF-002",
        re.compile(r"(?i)(file://|gopher://|dict://|https?://(127\.0\.0\.1|localhost|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+))"),
        "Internal loopback, RFC1918 private subnet, or dangerous URI scheme SSRF detected",
    ),
]

PATH_TRAVERSAL_PATTERN = re.compile(r"(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f|/etc/passwd|/etc/shadow|win\.ini)")


def _normalize_payload(raw: str) -> str:
    """Iteratively URL-decode up to 3 times to defeat double/triple-encoding WAF evasion."""
    decoded = raw
    for _ in range(3):
        next_val = urllib.parse.unquote_plus(decoded)
        if next_val == decoded:
            break
        decoded = next_val
    return decoded


def _inspect_jwt_header(auth_header: str) -> SecurityFinding | None:
    """Detect JWT 'alg: none' signature-stripping attacks in Authorization Bearer headers."""
    if not auth_header.lower().startswith("bearer "):
        return None
    token = auth_header.split(" ", 1)[1].strip()
    parts = token.split(".")
    if len(parts) < 2:
        return None
    try:
        # Pad base64url header segment to a multiple of 4
        padded = parts[0] + "=" * (-len(parts[0]) % 4)
        header_bytes = base64.urlsafe_b64decode(padded.encode("utf-8"))
        header_json = json.loads(header_bytes.decode("utf-8"))
        alg = str(header_json.get("alg", "")).lower()
        if alg == "none" or (len(parts) == 3 and parts[2] == ""):
            return SecurityFinding(
                rule_id="WAF-JWT-001",
                category="JWT_ABUSE",
                mitre_id="T1550.001",
                severity="CRITICAL",
                location="header:Authorization",
                matched_snippet=f"alg={header_json.get('alg')}",
                description="Unsigned JWT ('alg: none' or empty signature) authentication bypass attempt",
            )
    except Exception:
        return None
    return None


def inspect_http_request(
    policy: TenantPolicy,
    method: str,
    path: str,
    query_params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    body: str = "",
) -> InspectionResult:
    """
    Run an incoming HTTP request through all enabled WAF detectors for the given TenantPolicy.
    Returns an InspectionResult detailing every matched finding and whether to block the request.
    """
    start_ns = time.perf_counter_ns()
    findings: list[SecurityFinding] = []
    headers = headers or {}
    query_params = query_params or {}

    # 1. Inspect JWT Authorization header for algorithm confusion / signature stripping
    if policy.block_jwt_alg_none:
        for k, v in headers.items():
            if k.lower() == "authorization":
                jwt_finding = _inspect_jwt_header(v)
                if jwt_finding:
                    findings.append(jwt_finding)

    # 2. Collect normalized inspection targets across path, query parameters, and body
    targets: list[tuple[str, str]] = [("path", _normalize_payload(path))]
    for qk, qv in query_params.items():
        targets.append((f"query:{qk}", _normalize_payload(str(qv))))
    if body:
        targets.append(("body", _normalize_payload(body)))

    # Inspect select user-controlled headers (User-Agent, Referer, X-Forwarded-Host)
    for hk, hv in headers.items():
        if hk.lower() in ("user-agent", "referer", "x-forwarded-host", "x-custom-url"):
            targets.append((f"header:{hk}", _normalize_payload(hv)))

    # 3. Evaluate enabled detection modules against each normalized surface
    for location, text in targets:
        if policy.block_path_traversal:
            m = PATH_TRAVERSAL_PATTERN.search(text)
            if m:
                findings.append(
                    SecurityFinding(
                        rule_id="WAF-TRAV-001",
                        category="PATH_TRAVERSAL",
                        mitre_id="T1083",
                        severity="HIGH",
                        location=location,
                        matched_snippet=m.group(0)[:60],
                        description="Directory traversal or sensitive OS file access attempt detected",
                    )
                )

        if policy.block_sqli:
            for rule_id, pattern, desc in SQLI_PATTERNS:
                m = pattern.search(text)
                if m:
                    findings.append(
                        SecurityFinding(
                            rule_id=rule_id,
                            category="SQLI",
                            mitre_id="T1190",
                            severity="CRITICAL",
                            location=location,
                            matched_snippet=m.group(0)[:60],
                            description=desc,
                        )
                    )
                    break

        if policy.block_xss:
            for rule_id, pattern, desc in XSS_PATTERNS:
                m = pattern.search(text)
                if m:
                    findings.append(
                        SecurityFinding(
                            rule_id=rule_id,
                            category="XSS",
                            mitre_id="T1059.007",
                            severity="HIGH",
                            location=location,
                            matched_snippet=m.group(0)[:60],
                            description=desc,
                        )
                    )
                    break

        if policy.block_ssrf:
            for rule_id, pattern, desc in SSRF_PATTERNS:
                m = pattern.search(text)
                if m:
                    findings.append(
                        SecurityFinding(
                            rule_id=rule_id,
                            category="SSRF",
                            mitre_id="T1552.005",
                            severity="CRITICAL",
                            location=location,
                            matched_snippet=m.group(0)[:60],
                            description=desc,
                        )
                    )
                    break

    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
    return InspectionResult(
        blocked=len(findings) > 0,
        findings=findings,
        latency_ms=elapsed_ms,
    )