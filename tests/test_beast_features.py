# tests/test_beast_features.py
"""Offline tests for GraphQL introspection, sanitized curl/CVSS helpers, JSONL audit logging, and optional SPA browser guard."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from policy import AuditLogger, ProgramPolicy, ScopeViolationError, safe_request
from reporter import ReportGenerator
from spa_browser import capture_spa_endpoints, is_playwright_available
from vuln_plugins import (
    Finding,
    check_graphql_introspection,
    estimate_cvss_vector,
    format_curl_repro,
)


def _mock_resp(status=200, headers=None, text="", url="https://staging.example.com/graphql"):
    r = MagicMock()
    r.status_code = status
    r.headers = headers or {"Content-Type": "application/json"}
    r.text = text
    r.url = url
    return r


class TestBeastFeatures(unittest.TestCase):
    def setUp(self):
        self.policy = ProgramPolicy(
            program_name="Demo",
            platform="hackerone",
            environment="staging",
            in_scope_hosts=["staging.example.com"],
            allowed_schemes=("https",),
            allowed_methods=("GET", "HEAD", "OPTIONS"),
            scan_mode="safe",
        )

    def test_graphql_introspection_read_only_get_and_mutations(self):
        session = MagicMock()
        schema_resp = {
            "data": {
                "__schema": {
                    "queryType": {"name": "Query"},
                    "mutationType": {"name": "Mutation"},
                    "types": [
                        {"name": "__Schema", "kind": "OBJECT"},
                        {"name": "User", "kind": "OBJECT"},
                        {"name": "Invoice", "kind": "OBJECT"},
                    ],
                }
            }
        }
        session.request.return_value = _mock_resp(200, text=json.dumps(schema_resp))
        findings = check_graphql_introspection(session, "https://staging.example.com/graphql", self.policy)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "Medium")
        self.assertIn("Mutations Exposed", findings[0].type)
        self.assertTrue(findings[0].curl_repro.startswith("curl "))
        self.assertTrue(findings[0].cvss_vector.startswith("CVSS:3.1/"))

    def test_graphql_introspection_disabled_returns_empty(self):
        session = MagicMock()
        session.request.return_value = _mock_resp(
            200,
            text=json.dumps({"errors": [{"message": "Introspection is disabled"}]}),
        )
        self.assertEqual(
            check_graphql_introspection(session, "https://staging.example.com/graphql", self.policy),
            [],
        )

    def test_curl_repro_redacts_secrets_and_cvss_lookup(self):
        cmd = format_curl_repro(
            "GET",
            "https://staging.example.com/api/me",
            headers={
                "Authorization": "Bearer TOP_SECRET",
                "Cookie": "sid=SECRET_COOKIE",
                "Origin": "https://scope-check.invalid",
            },
        )
        self.assertNotIn("TOP_SECRET", cmd)
        self.assertNotIn("SECRET_COOKIE", cmd)
        self.assertIn("<REDACTED>", cmd)
        self.assertIn("Origin: https://scope-check.invalid", cmd)
        self.assertTrue(estimate_cvss_vector("cors_misconfig", "High").startswith("CVSS:3.1/"))

    def test_markdown_includes_curl_and_cvss(self):
        finding = Finding(
            type="CORS Arbitrary Origin Reflection with Credentials",
            check_id="cors_misconfig",
            severity="High",
            confidence="High",
            cwe="CWE-942",
            owasp="A05:2021 Security Misconfiguration",
            url="https://staging.example.com/api/me",
            method="GET",
            parameter=["Origin"],
            evidence="Reflected Origin with ACAC=true",
            curl_repro=format_curl_repro("GET", "https://staging.example.com/api/me", headers={"Origin": "https://scope-check.invalid"}),
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            paths = ReportGenerator(tmpdir).generate([finding], "demo")
            md = paths["md"].read_text(encoding="utf-8")
            self.assertIn("Indicative CVSS 3.1:", md)
            self.assertIn("CVSS:3.1/", md)
            self.assertIn("Sanitized Repro Command", md)
            self.assertIn("curl", md)

    def test_jsonl_audit_logger_records_allowed_and_blocked(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "audit.jsonl"
            logger = AuditLogger(log_path)
            session = MagicMock()
            session.request.return_value = _mock_resp(200)

            safe_request(
                session,
                "GET",
                "https://staging.example.com/ok",
                self.policy,
                audit_logger=logger,
                headers={"Authorization": "Bearer NEVER_LOGGED"},
            )
            with self.assertRaises(ScopeViolationError):
                safe_request(
                    session,
                    "GET",
                    "https://evil.other.org/blocked",
                    self.policy,
                    audit_logger=logger,
                )

            raw = log_path.read_text(encoding="utf-8")
            self.assertNotIn("NEVER_LOGGED", raw)
            entries = [json.loads(line) for line in raw.splitlines() if line.strip()]
            self.assertEqual(len(entries), 2)
            self.assertEqual(entries[0]["decision"], "allowed")
            self.assertEqual(entries[0]["status_code"], 200)
            self.assertEqual(entries[1]["decision"], "blocked")

    def test_optional_playwright_graceful_error_when_missing(self):
        if not is_playwright_available():
            with self.assertRaises(RuntimeError) as ctx:
                capture_spa_endpoints(["https://staging.example.com/"], self.policy)
            self.assertIn("Playwright is not installed", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
