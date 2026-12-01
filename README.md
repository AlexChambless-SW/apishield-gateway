# APIShield Gateway

**Multi-Tenant API Security Gateway, Inline Web Application Firewall (WAF), & Live SOC Telemetry Console**

APIShield Gateway is an inline Layer-7 reverse proxy and security operations platform built with **Python (FastAPI, SQLite, httpx)** and **React + TypeScript (Vite)**. It inspects incoming HTTP traffic across paths, query strings, headers, bearer tokens, and request bodies before forwarding clean requests to upstream microservices.

---

## Security Engineering Highlights

- **Credential Storage**: Tenant `X-API-Key` secrets are generated via `secrets.token_urlsafe(24)` and persisted strictly as **SHA-256 hex digests**. Raw keys are displayed once upon provisioning and stripped before upstream forwarding (OWASP API2:2023).
- **Sliding-Window Rate Limiting**: Thread-safe monotonic `collections.deque` log per `<tenant_id>:<client_ip>` prevents boundary-burst bypasses and emits `429` + `Retry-After` headers (OWASP API4:2023 / MITRE `T1498`).
- **SQL Injection Detection**: Multi-pass URL-decoding paired with signature detection across query parameters, paths, and JSON/form payloads (OWASP API8:2023 / MITRE `T1190`).
- **SSRF Protection**: Inspects outbound URLs for loopback addresses, RFC-1918 private networks, and cloud metadata endpoints `169.254.169.254` (OWASP API7:2023 / MITRE `T1090`).
- **XSS & Path Traversal**: Detects script injection vectors and encoded directory traversal sequences (CWE-79 & CWE-22 / MITRE `T1059.007`, `T1083`).
- **JWT `alg:none` Guard**: Decodes Base64URL JWT headers from `Authorization: Bearer` tokens and blocks unsigned tokens (CWE-345 / MITRE `T1550.001`).
- **Dynamic Policy Control**: Per-tenant SQLite policies allow security engineers to toggle individual detectors live via `PATCH /api/v1/tenants/{id}` with strict column allowlisting.

---

## Quickstart

### 1. Start the FastAPI Gateway & WAF Engine
    pip install -r requirements.txt
    python3 -m unittest discover -v -s tests -t .
    uvicorn apishield.api.app:app --reload --port 8000

### 2. Start the React + TypeScript SOC Dashboard
    cd dashboard
    npm install
    npm run dev

Open port `5173` in your browser and click **Simulate Attack Wave** to generate a live batch of SQLi, SSRF, XSS, Path Traversal, JWT `alg:none`, and clean API requests.

### 3. Run via Docker Compose
    docker compose up --build
