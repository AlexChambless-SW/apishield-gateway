import base64
import json
import unittest

from apishield.models import TenantPolicy
from apishield.waf.inspector import inspect_http_request


class TestWAFInspector(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = TenantPolicy(
            tenant_id="tenant-acme",
            name="Acme Production API",
            api_key_hash="hash123",
            upstream_url="http://localhost:9000",
        )

    def test_clean_request_allowed(self):
        res = inspect_http_request(
            self.policy,
            method="POST",
            path="/api/v1/orders",
            query_params={"page": "1", "status": "shipped"},
            headers={"User-Agent": "Mozilla/5.0"},
            body='{"item": "wireless-keyboard", "quantity": 2}',
        )
        self.assertFalse(res.blocked)
        self.assertEqual(len(res.findings), 0)

    def test_detects_sqli_xss_ssrf_and_path_traversal(self):
        # 1. Double-URL-encoded SQLi
        sqli = inspect_http_request(
            self.policy,
            method="GET",
            path="/api/v1/users",
            query_params={"id": "1%2527%2520OR%25201%253D1--"},
        )
        self.assertTrue(sqli.blocked)
        self.assertEqual(sqli.findings[0].category, "SQLI")

        # 2. Cloud IMDS SSRF in JSON webhook payload
        ssrf = inspect_http_request(
            self.policy,
            method="POST",
            path="/api/v1/webhooks",
            body='{"callback_url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"}',
        )
        self.assertTrue(ssrf.blocked)
        self.assertEqual(ssrf.findings[0].category, "SSRF")

        # 3. XSS payload
        xss = inspect_http_request(
            self.policy,
            method="POST",
            path="/api/v1/comments",
            body='{"comment": "<img src=x onerror=alert(document.cookie)>"}',
        )
        self.assertTrue(xss.blocked)
        self.assertEqual(xss.findings[0].category, "XSS")

        # 4. Path traversal
        trav = inspect_http_request(
            self.policy,
            method="GET",
            path="/api/v1/files/..%2f..%2f..%2fetc/passwd",
        )
        self.assertTrue(trav.blocked)
        self.assertEqual(trav.findings[0].category, "PATH_TRAVERSAL")

    def test_detects_jwt_alg_none_bypass(self):
        header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).decode().rstrip("=")
        payload = base64.urlsafe_b64encode(json.dumps({"sub": "admin", "role": "superuser"}).encode()).decode().rstrip("=")
        forged_jwt = f"{header}.{payload}."

        res = inspect_http_request(
            self.policy,
            method="GET",
            path="/api/v1/admin/settings",
            headers={"Authorization": f"Bearer {forged_jwt}"},
        )
        self.assertTrue(res.blocked)
        self.assertEqual(res.findings[0].category, "JWT_ABUSE")


if __name__ == "__main__":
    unittest.main()