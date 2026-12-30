# tests/test_scanner.py
"""Offline unit tests for policy enforcement, safe checks, crawler, and reporting."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from crawler import PageSnapshot, normalize_url
from form_extractor import parse_forms_from_html
from payloads import BLOCKED_UNSAFE_CATEGORIES, load_payloads
from policy import ProgramPolicy, ScopeViolationError, safe_request
from reporter import ReportGenerator, sanitize_csv_cell, sanitize_filename
from vuln_plugins import (
    CANARY_HOST,
    Finding,
    analyze_js_content,
    check_canary_reflection,
    check_cookie_security,
    check_cors_misconfig,
    check_csrf_forms,
    check_exposed_metadata,
    check_open_redirect_canary,
    check_security_headers,
    deduplicate_findings,
)


def _mock_response(status=200, headers=None, text="", url="https://app.example.com/"):
    resp = MagicMock()
    resp.status_code = status
    resp.headers = headers or {}
    resp.text = text
    resp.url = url
    return resp


class TestProgramPolicy(unittest.TestCase):
    def setUp(self):
        self.policy = ProgramPolicy(
            program_name="Test Bounty",
            platform="hackerone",
            environment="staging",
            researcher_handle="tester",
            in_scope_hosts=["example.com", "*.example.com"],
            out_of_scope_hosts=["status.example.com"],
            out_of_scope_paths=[r"^/logout", r"^/billing"],
            allowed_schemes=("https",),
            allowed_methods=("GET", "HEAD"),
            required_headers={"X-Bug-Bounty": "tester"},
            auth_header_env="TEST_AUTH_HEADER_ENV",
        )

    def test_scope_matching(self):
        self.assertTrue(self.policy.is_url_in_scope("https://example.com/home")[0])
        self.assertTrue(self.policy.is_url_in_scope("https://api.example.com/v1")[0])
        # Suffix spoofing must fail.
        self.assertFalse(self.policy.is_url_in_scope("https://evilexample.com/")[0])
        # Out-of-scope host & paths must fail.
        self.assertFalse(self.policy.is_url_in_scope("https://status.example.com/")[0])
        self.assertFalse(self.policy.is_url_in_scope("https://example.com/logout")[0])
        self.assertFalse(self.policy.is_url_in_scope("https://example.com/billing/pay")[0])
        # Disallowed scheme must fail.
        self.assertFalse(self.policy.is_url_in_scope("http://example.com/")[0])
        self.assertFalse(self.policy.is_url_in_scope("javascript:void(0)")[0])

    def test_headers_loaded_from_env(self):
        with patch.dict(os.environ, {"TEST_AUTH_HEADER_ENV": "Bearer token123"}):
            headers = self.policy.build_headers()
        self.assertEqual(headers["X-Bug-Bounty"], "tester")
        self.assertEqual(headers["X-Bug-Bounty-Researcher"], "tester")
        self.assertEqual(headers["Authorization"], "Bearer token123")

    def test_safe_request_blocks_disallowed_method(self):
        session = MagicMock()
        with self.assertRaises(ScopeViolationError):
            safe_request(session, "DELETE", "https://example.com/item/1", self.policy)
        session.request.assert_not_called()

    def test_safe_request_blocks_out_of_scope_redirect(self):
        session = MagicMock()
        session.request.return_value = _mock_response(
            status=302,
            headers={"Location": "https://other.org/landing"},
            url="https://example.com/go",
        )
        with self.assertRaises(ScopeViolationError):
            safe_request(session, "GET", "https://example.com/go", self.policy, follow_redirects=True)

    def test_load_example_policy_file(self):
        example_path = Path(__file__).resolve().parent.parent / "examples" / "program_policy.example.json"
        loaded = ProgramPolicy.from_file(example_path)
        self.assertEqual(loaded.platform, "hackerone")
        self.assertEqual(loaded.scan_mode, "passive")
        self.assertTrue(loaded.is_url_in_scope("https://api.staging.example.com/health")[0])


class TestCrawlerAndForms(unittest.TestCase):
    def test_normalize_url(self):
        self.assertEqual(
            normalize_url("HTTPS://Example.COM:443/path/?b=2&a=1#frag"),
            "https://example.com/path?a=1&b=2",
        )
        self.assertEqual(
            normalize_url("http://example.com:80/"),
            "http://example.com/",
        )

    def test_csrf_field_scoped_per_form(self):
        html = """
        <form action="/with-token" method="post">
            <input type="hidden" name="csrf_token" value="abc">
            <input type="text" name="email">
        </form>
        <form action="/no-token" method="post">
            <input type="text" name="name">
        </form>
        """
        forms = parse_forms_from_html(html, "https://example.com/page")
        self.assertEqual(len(forms), 2)
        self.assertTrue(forms[0]["has_csrf_field"])
        self.assertFalse(forms[1]["has_csrf_field"])

        page = PageSnapshot(
            url="https://example.com/page",
            status_code=200,
            headers={"Content-Type": "text/html"},
            content_type="text/html",
            body=html,
            forms=forms,
        )
        findings = check_csrf_forms(page)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].url, "https://example.com/no-token")


class TestSafeChecks(unittest.TestCase):
    def test_security_headers_and_cookies(self):
        page = PageSnapshot(
            url="https://example.com/",
            status_code=200,
            headers={
                "Content-Type": "text/html",
                "Server": "nginx/1.24.0",
                "X-Powered-By": "Express",
            },
            content_type="text/html",
            body="",
            set_cookies=["sessionid=xyz; Path=/"],
        )
        header_findings = check_security_headers(page)
        cookie_findings = check_cookie_security(page)
        titles = {f.type for f in header_findings}
        self.assertIn("Missing HSTS Header", titles)
        self.assertIn("Missing Content-Security-Policy Header", titles)
        self.assertIn("Missing Clickjacking Protection", titles)
        self.assertIn("Server Version Disclosure", titles)
        self.assertEqual(len(cookie_findings), 1)
        self.assertIn("Secure", cookie_findings[0].evidence)
        self.assertIn("HttpOnly", cookie_findings[0].evidence)
        self.assertIn("SameSite", cookie_findings[0].evidence)

    def test_js_secret_redaction_and_sourcemap_ref(self):
        fake_key = "AKIA" + "0123456789ABCDEF"
        js = f'const k = "{fake_key}"; const ip = "10.0.1.5"; el.innerHTML = x;\n//# sourceMappingURL=app.js.map'
        findings, maps = analyze_js_content("https://example.com/static/app.js", js)
        self.assertEqual(maps, ["https://example.com/static/app.js.map"])
        self.assertTrue(any("AWS Access Key" in f.type for f in findings))
        # Ensure raw matched secret never leaks into finding evidence.
        for f in findings:
            self.assertNotIn(fake_key, f.evidence)
            self.assertTrue(f.needs_manual_review)

    def test_cors_arbitrary_reflection_with_credentials(self):
        policy = ProgramPolicy.default_for_target("https://example.com/", scan_mode="safe")
        session = MagicMock()
        session.request.return_value = _mock_response(
            headers={
                "Access-Control-Allow-Origin": f"https://{CANARY_HOST}",
                "Access-Control-Allow-Credentials": "true",
            }
        )
        findings = check_cors_misconfig(session, "https://example.com/", policy)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "High")

    def test_exposed_metadata_filters_spa_soft_404(self):
        policy = ProgramPolicy.default_for_target("https://example.com/", scan_mode="safe")
        session = MagicMock()
        spa_html = "<!DOCTYPE html><html><body>SPA App Shell</body></html>"
        session.request.return_value = _mock_response(
            status=200,
            headers={"Content-Type": "text/html"},
            text=spa_html,
        )
        findings = check_exposed_metadata(
            session,
            "https://example.com/",
            ["https://example.com/app.js.map"],
            policy,
        )
        self.assertEqual(findings, [])

    def test_open_redirect_canary_avoids_normal_redirects(self):
        policy = ProgramPolicy.default_for_target("https://example.com/", scan_mode="safe")
        session = MagicMock()
        session.request.return_value = _mock_response(
            status=302,
            headers={"Location": "https://example.com/dashboard"},
        )
        self.assertEqual(
            check_open_redirect_canary(session, "https://example.com/login?next=/home", policy),
            [],
        )

        session.request.return_value = _mock_response(
            status=302,
            headers={"Location": f"https://{CANARY_HOST}/redirect-check"},
        )
        findings = check_open_redirect_canary(session, "https://example.com/login?next=/home", policy)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].cwe, "CWE-601")

    def test_canary_reflection_checks_html_only(self):
        policy = ProgramPolicy.default_for_target("https://example.com/", scan_mode="safe")
        session = MagicMock()

        def fake_req(method, url, **_kwargs):
            # Echo query string into body to simulate reflection.
            return _mock_response(status=200, headers={"Content-Type": "text/html"}, text=f"<p>{url}</p>")

        session.request.side_effect = fake_req
        findings = check_canary_reflection(session, "https://example.com/search?q=test", policy)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "Info")
        self.assertTrue(findings[0].needs_manual_review)

    def test_deduplicate_findings(self):
        f1 = Finding(
            type="Missing HSTS Header",
            check_id="security_headers",
            severity="Low",
            confidence="Confirmed",
            cwe="CWE-319",
            owasp="A05",
            url="https://example.com/",
            method="GET",
            parameter=["Strict-Transport-Security"],
        )
        f2 = Finding(
            type="Missing HSTS Header",
            check_id="security_headers",
            severity="Low",
            confidence="Confirmed",
            cwe="CWE-319",
            owasp="A05",
            url="https://example.com/",
            method="GET",
            parameter=["Strict-Transport-Security"],
        )
        self.assertEqual(len(deduplicate_findings([f1, f2])), 1)


class TestReporterAndPayloads(unittest.TestCase):
    def test_sanitizers(self):
        self.assertNotIn(":", sanitize_filename("https://example.com:8443/a?b=1&c=2"))
        self.assertEqual(sanitize_csv_cell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0")
        self.assertEqual(sanitize_csv_cell("normal text"), "normal text")

    def test_report_html_autoescape_and_markdown(self):
        untrusted = '<script>alert("xss")</script>'
        finding = Finding(
            type="Test Finding",
            check_id="test",
            severity="Low",
            confidence="Low",
            cwe="CWE-79",
            owasp="A03",
            url="https://example.com/",
            method="GET",
            parameter=["q"],
            evidence=untrusted,
            description="Test description",
            remediation="Encode output.",
            needs_manual_review=True,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            gen = ReportGenerator(output_dir=tmpdir)
            paths = gen.generate(
                [finding],
                "https://example.com:8443/app?x=1",
                policy_summary={"program_name": "Demo", "platform": "bugcrowd", "environment": "staging", "scan_mode": "passive", "rate_limit_rps": 1.0, "in_scope_hosts": ["example.com"]},
            )
            html_text = paths["html"].read_text(encoding="utf-8")
            self.assertNotIn(untrusted, html_text)
            self.assertIn("&lt;script&gt;", html_text)
            md_text = paths["md"].read_text(encoding="utf-8")
            self.assertIn("Severity Summary", md_text)
            self.assertIn("Test Finding", md_text)
            for fmt in ("json", "csv", "html", "pdf", "md"):
                self.assertTrue(paths[fmt].exists())
                self.assertGreater(paths[fmt].stat().st_size, 0)

    def test_empty_csv_still_writes_header(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            gen = ReportGenerator(output_dir=tmpdir)
            paths = gen.generate([], "https://example.com/")
            csv_text = paths["csv"].read_text(encoding="utf-8").strip()
            self.assertTrue(csv_text.startswith("id,severity,confidence"))

    def test_payload_loader_flattens_and_blocks_unsafe(self):
        loaded = load_payloads(safe_only=True)
        for key, value in loaded.items():
            self.assertIsInstance(value, list, f"{key} must be flattened to list")
        self.assertTrue(len(BLOCKED_UNSAFE_CATEGORIES) > 0)


if __name__ == "__main__":
    unittest.main()
