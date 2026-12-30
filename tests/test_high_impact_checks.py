# tests/test_high_impact_checks.py
"""Offline tests for IDOR/BOLA, privesc classification, CORS null/preflight, OAuth/OIDC, JWT, and OpenAPI auth gaps."""

from __future__ import annotations

import base64
import json
import os
import unittest
from unittest.mock import MagicMock, patch

from access_control import AccessControlDiffer, AuthProfile, compare_responses, resolve_template_for_role
from endpoint_discovery import DiscoveredEndpoint, audit_openapi_auth_gaps
from policy import ProgramPolicy
from vuln_plugins import (
    CANARY_HOST,
    check_cors_misconfig,
    check_jwt_hygiene,
    check_oauth_flow,
    check_oidc_discovery,
)


def _b64url(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _mock_resp(status=200, headers=None, text="", url="https://staging.example.com/"):
    r = MagicMock()
    r.status_code = status
    r.headers = headers or {}
    r.text = text
    r.url = url
    return r


class TestHighImpactChecks(unittest.TestCase):
    def setUp(self):
        self.policy = ProgramPolicy(
            program_name="Demo",
            platform="hackerone",
            environment="staging",
            in_scope_hosts=["staging.example.com"],
            allowed_schemes=("https",),
            allowed_methods=("GET", "HEAD", "OPTIONS"),
            scan_mode="safe",
            auth_profiles={
                "owner": {"auth_header_env": "HI_OWNER_AUTH"},
                "viewer": {"auth_header_env": "HI_VIEWER_AUTH"},
            },
        )

    def test_parameterized_idor_detection_with_test_ids(self):
        template = "https://staging.example.com/api/users/{id}/profile"
        test_ids = {"id": {"owner": "101", "viewer": "202"}}
        resolved = resolve_template_for_role(template, "owner", test_ids)
        self.assertEqual(resolved, "https://staging.example.com/api/users/101/profile")

        def fake_request(_self, method, url, headers=None, **_kwargs):
            # Simulate missing object-level auth: viewer gets owner's record 101.
            return _mock_resp(
                200,
                {"Content-Type": "application/json"},
                json.dumps({"id": 101, "email": "owner@example.com", "role": "owner"}),
                url=url,
            )

        differ = AccessControlDiffer(self.policy)
        env = {"HI_OWNER_AUTH": "Bearer tok-owner", "HI_VIEWER_AUTH": "Bearer tok-viewer"}
        with patch.dict(os.environ, env, clear=False), patch("requests.Session.request", new=fake_request):
            findings = differ.run([template], "owner", ["viewer"], test_ids=test_ids)

        self.assertEqual(len(findings), 1)
        self.assertIn("IDOR", findings[0].type)
        self.assertEqual(findings[0].severity, "High")
        self.assertNotIn("tok-viewer", findings[0].http_evidence)

    def test_privilege_escalation_route_classification(self):
        owner = AuthProfile(name="owner", auth_header_env="HI_OWNER_AUTH")
        viewer = AuthProfile(name="viewer", auth_header_env="HI_VIEWER_AUTH")
        body = json.dumps({"audit_logs": ["entry1", "entry2"], "role": "admin"})
        finding = compare_responses(
            "https://staging.example.com/api/admin/audit",
            owner,
            (200, "application/json", body),
            viewer,
            (200, "application/json", body),
        )
        self.assertIsNotNone(finding)
        self.assertIn("Privilege Escalation", finding.type)
        self.assertEqual(finding.severity, "High")
        self.assertEqual(finding.cwe, "CWE-863")

    def test_cors_null_origin_and_preflight(self):
        session = MagicMock()

        def fake_req(method, url, headers=None, **_kwargs):
            origin = (headers or {}).get("Origin", "")
            if origin == "null":
                return _mock_resp(
                    200,
                    {"Access-Control-Allow-Origin": "null", "Access-Control-Allow-Credentials": "true"},
                )
            if method == "OPTIONS" and origin == f"https://{CANARY_HOST}":
                return _mock_resp(
                    204,
                    {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"},
                )
            return _mock_resp(200, {"Access-Control-Allow-Origin": "https://staging.example.com"})

        session.request.side_effect = fake_req
        findings = check_cors_misconfig(session, "https://staging.example.com/api/me", self.policy)
        titles = {f.type for f in findings}
        self.assertIn("CORS Null Origin Accepted with Credentials", titles)
        self.assertIn("CORS Arbitrary Origin Reflection (Preflight) with Credentials", titles)
        self.assertTrue(all(f.severity == "High" for f in findings))

    def test_oauth_missing_state_and_redirect_uri_canary(self):
        session = MagicMock()
        session.request.return_value = _mock_resp(
            302,
            {"Location": f"https://{CANARY_HOST}/redirect-check?code=demo"},
        )
        url = "https://staging.example.com/oauth/authorize?client_id=demo&redirect_uri=https://staging.example.com/cb"
        findings = check_oauth_flow(session, url, self.policy)
        titles = {f.type for f in findings}
        self.assertTrue(any("Missing state Parameter" in t for t in titles))
        self.assertTrue(any("Open Redirect Chaining Risk" in t for t in titles))

    def test_oidc_discovery_checks(self):
        session = MagicMock()
        session.request.return_value = _mock_resp(
            200,
            {"Content-Type": "application/json"},
            json.dumps(
                {
                    "issuer": "https://staging.example.com",
                    "token_endpoint": "http://staging.example.com/oauth/token",
                    "grant_types_supported": ["authorization_code", "implicit"],
                }
            ),
        )
        findings = check_oidc_discovery(session, "https://staging.example.com/", self.policy)
        titles = {f.type for f in findings}
        self.assertIn("OIDC Discovery Exposes Plaintext HTTP Endpoints", titles)
        self.assertIn("OIDC Discovery Supports Deprecated Implicit Grant", titles)

    def test_jwt_hygiene_redacts_values(self):
        tok = f"{_b64url({'alg': 'none', 'typ': 'JWT'})}.{_b64url({'sub': 'alice', 'secret_key': 'DO_NOT_LEAK'})}."
        findings = check_jwt_hygiene(f"Bearer {tok}", source_label="owner:HI_OWNER_AUTH")
        titles = {f.type for f in findings}
        self.assertIn("JWT Uses Insecure 'none' Algorithm (ATO Risk)", titles)
        self.assertIn("JWT Missing Expiration (exp) Claim", titles)
        self.assertIn("Sensitive Claim Key Found in JWT Payload", titles)
        for f in findings:
            self.assertNotIn("DO_NOT_LEAK", f.evidence)

    def test_openapi_sensitive_auth_gaps(self):
        eps = [
            DiscoveredEndpoint(url="https://staging.example.com/api/orders", method="GET", source="openapi", requires_auth=True),
            DiscoveredEndpoint(url="https://staging.example.com/api/admin/export", method="GET", source="openapi", requires_auth=False),
            DiscoveredEndpoint(url="https://staging.example.com/api/public/ping", method="GET", source="openapi", requires_auth=False),
        ]
        leads = audit_openapi_auth_gaps(eps)
        self.assertEqual(len(leads), 1)
        self.assertIn("/api/admin/export", leads[0]["url"])


if __name__ == "__main__":
    unittest.main()
