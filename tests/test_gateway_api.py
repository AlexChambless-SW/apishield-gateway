import tempfile
import unittest
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from apishield.api.app import create_app


class TestGatewayIntegration(unittest.TestCase):
    """
    End-to-end integration tests covering tenant onboarding, API key hashing,
    clean reverse-proxy forwarding, inline WAF blocking, rate limiting, and SOC telemetry.
    """

    def setUp(self) -> None:
        """Spin up an isolated temporary SQLite DB and mock upstream origin server per test."""
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmpdir.name) / "test_gateway.db")

        # Mock upstream backend service using httpx.MockTransport (no external network needed)
        def mock_upstream(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "upstream_received": True,
                    "method": request.method,
                    "path": request.url.path,
                    "tenant_header": request.headers.get("x-apishield-tenant"),
                    "api_key_leaked": "x-api-key" in request.headers,
                },
            )

        transport = httpx.MockTransport(mock_upstream)
        self.app = create_app(db_path=self.db_path, http_transport=transport)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        """Clean up temporary SQLite database artifacts."""
        self.tmpdir.cleanup()

    def test_end_to_end_proxy_waf_enforcement_and_telemetry(self) -> None:
        """
        Verify full gateway lifecycle:
            1. Provision a new tenant via POST /api/v1/tenants.
            2. Reject unauthenticated proxy calls with 401.
            3. Forward clean POST requests upstream while stripping X-API-Key.
            4. Block SQLi and SSRF attacks inline with 403 Forbidden + MITRE IDs.
            5. Confirm /api/v1/stats and /api/v1/events accurately record all telemetry.
        """
        # 1. Onboard a new tenant
        create_resp = self.client.post(
            "/api/v1/tenants",
            json={
                "name": "Fintech Checkout Service",
                "upstream_url": "http://checkout-internal:8080",
                "rate_limit_rpm": 60,
            },
        )
        self.assertEqual(create_resp.status_code, 201)
        tenant_data = create_resp.json()
        api_key = tenant_data["api_key"]
        tenant_id = tenant_data["tenant_id"]
        self.assertTrue(api_key.startswith("apishield_"))

        # 2. Unauthenticated request must be rejected with 401
        unauth = self.client.get("/proxy/api/v1/balance")
        self.assertEqual(unauth.status_code, 401)

        # 3. Clean request should pass WAF inspection and reach mock upstream
        clean_resp = self.client.post(
            "/proxy/api/v1/payments",
            headers={"X-API-Key": api_key},
            json={"amount": 49.99, "currency": "USD"},
        )
        self.assertEqual(clean_resp.status_code, 200)
        body = clean_resp.json()
        self.assertTrue(body["upstream_received"])
        self.assertEqual(body["path"], "/api/v1/payments")
        self.assertEqual(body["tenant_header"], tenant_id)
        # Ensure gateway stripped X-API-Key before forwarding upstream
        self.assertFalse(body["api_key_leaked"])

        # 4. Malicious SQLi + Cloud IMDS SSRF attack must be blocked with 403
        attack_resp = self.client.post(
            "/proxy/api/v1/webhooks?user=1%27%20OR%201%3D1--",
            headers={"X-API-Key": api_key},
            json={"webhook_url": "http://169.254.169.254/latest/meta-data/"},
        )
        self.assertEqual(attack_resp.status_code, 403)
        attack_body = attack_resp.json()
        categories = {f["category"] for f in attack_body["findings"]}
        self.assertIn("SQLI", categories)
        self.assertIn("SSRF", categories)

        # 5. Verify SOC telemetry stats and event feed
        stats = self.client.get("/api/v1/stats").json()
        self.assertEqual(stats["total_requests"], 2)
        self.assertEqual(stats["allowed_requests"], 1)
        self.assertEqual(stats["blocked_requests"], 1)
        self.assertEqual(stats["attacks_by_category"]["SQLI"], 1)
        self.assertEqual(stats["attacks_by_category"]["SSRF"], 1)

        blocked_events = self.client.get("/api/v1/events?blocked_only=true").json()
        self.assertEqual(len(blocked_events), 1)
        self.assertEqual(blocked_events[0]["status_code"], 403)

    def test_sliding_window_rate_limiter_enforces_429(self) -> None:
        """Verify per-tenant sliding-window rate limiter returns 429 + Retry-After on burst."""
        create_resp = self.client.post(
            "/api/v1/tenants",
            json={
                "name": "Strict Rate Tenant",
                "upstream_url": "http://internal:8080",
                "rate_limit_rpm": 2,
            },
        )
        api_key = create_resp.json()["api_key"]

        # First 2 requests succeed
        self.assertEqual(
            self.client.get("/proxy/ping", headers={"X-API-Key": api_key}).status_code, 200
        )
        self.assertEqual(
            self.client.get("/proxy/ping", headers={"X-API-Key": api_key}).status_code, 200
        )

        # 3rd request within 60s must be throttled with HTTP 429
        throttled = self.client.get("/proxy/ping", headers={"X-API-Key": api_key})
        self.assertEqual(throttled.status_code, 429)
        self.assertIn("Retry-After", throttled.headers)

    def test_dynamic_waf_policy_toggle(self) -> None:
        """Verify PATCH /api/v1/tenants/{id} can disable SQLi blocking in real time."""
        create_resp = self.client.post(
            "/api/v1/tenants",
            json={"name": "Toggle Tenant", "upstream_url": "http://internal:8080"},
        )
        tenant_id = create_resp.json()["tenant_id"]
        api_key = create_resp.json()["api_key"]

        # Blocked initially when block_sqli=True
        r1 = self.client.get(
            "/proxy/items?q=1' OR 1=1--", headers={"X-API-Key": api_key}
        )
        self.assertEqual(r1.status_code, 403)

        # Disable SQLi blocking via Management Plane PATCH
        patch_resp = self.client.patch(
            f"/api/v1/tenants/{tenant_id}", json={"block_sqli": False}
        )
        self.assertEqual(patch_resp.status_code, 200)
        self.assertFalse(patch_resp.json()["block_sqli"])

        # Same request now passes through to upstream
        r2 = self.client.get(
            "/proxy/items?q=1' OR 1=1--", headers={"X-API-Key": api_key}
        )
        self.assertEqual(r2.status_code, 200)


if __name__ == "__main__":
    unittest.main()