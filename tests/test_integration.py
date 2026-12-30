# tests/test_integration.py
"""End-to-end integration test against a local loopback HTTP test server."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from unittest.mock import patch

from access_control import AccessControlDiffer
from diff_reports import compare_reports
from endpoint_discovery import discover_from_pages, export_inventory
from policy import ProgramPolicy
from reporter import ReportGenerator
from scanner import run_audit
from vuln_plugins import format_http_evidence


class _LocalTestAppHandler(BaseHTTPRequestHandler):
    def log_message(self, _format, *_args):
        # Silence per-request stdout noise during tests.
        return

    def _send(self, status, body, content_type="text/html; charset=utf-8", extra_headers=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Server", "TestServer/1.2")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        origin = self.headers.get("Origin")
        auth = self.headers.get("Authorization", "")

        if path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /secret-robots-blocked\n", "text/plain")
            return

        if path == "/":
            html = """<!DOCTYPE html>
            <html>
              <head><script src="/app.js"></script></head>
              <body>
                <a href="/search?q=hello">Search</a>
                <a href="/login?next=/home">Login</a>
                <a href="/out-of-scope-page">Excluded</a>
                <a href="/secret-robots-blocked">Robots</a>
                <form action="/update" method="post"><input name="bio" type="text"></form>
              </body>
            </html>"""
            self._send(200, html, extra_headers={"Set-Cookie": "sid=abc123; Path=/"})
            return

        if path == "/app.js":
            js = 'fetch("/api/profile");\n//# sourceMappingURL=app.js.map\n'
            self._send(200, js, "application/javascript")
            return

        if path == "/app.js.map":
            body = json.dumps({"version": 3, "sources": ["src/app.js"], "mappings": "AAAA"})
            self._send(200, body, "application/json")
            return

        if path == "/openapi.json":
            spec = {
                "openapi": "3.0.0",
                "paths": {
                    "/api/profile": {"get": {}},
                    "/api/admin": {"get": {}},
                },
            }
            self._send(200, json.dumps(spec), "application/json")
            return

        if path == "/search":
            q = qs.get("q", [""])[0]
            self._send(200, f"<!DOCTYPE html><html><body>Result: {q}</body></html>")
            return

        if path == "/login":
            nxt = qs.get("next", ["/home"])[0]
            self._send(302, "", extra_headers={"Location": nxt})
            return

        if path == "/api/profile":
            extra = {}
            if origin:
                extra["Access-Control-Allow-Origin"] = origin
                extra["Access-Control-Allow-Credentials"] = "true"
            self._send(200, json.dumps({"org": "demo", "plan": "pro", "role": "shared"}), "application/json", extra)
            return

        if path == "/api/admin":
            if auth == "Bearer owner-secret-tok":
                self._send(200, json.dumps({"admin": True, "audit": "ok"}), "application/json")
            else:
                self._send(403, json.dumps({"error": "forbidden"}), "application/json")
            return

        if path in ("/out-of-scope-page", "/secret-robots-blocked"):
            self._send(200, "<!DOCTYPE html><html><body>SHOULD_NOT_BE_CRAWLED</body></html>")
            return

        self._send(404, "not found", "text/plain")


class TestEndToEndPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _LocalTestAppHandler)
        cls.port = cls.server.server_port
        cls.base_url = f"http://127.0.0.1:{cls.port}/"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def test_http_evidence_redacts_sensitive_headers(self):
        snippet = format_http_evidence(
            "GET",
            "https://example.com/api/me?tab=security",
            request_headers={
                "Authorization": "Bearer TOP_SECRET_TOKEN",
                "Cookie": "session=TOP_SECRET_COOKIE",
                "Origin": "https://scope-check.invalid",
            },
            status_code=200,
            response_headers={
                "Set-Cookie": "sid=SECRET_SID; HttpOnly",
                "Access-Control-Allow-Origin": "https://scope-check.invalid",
            },
        )
        self.assertNotIn("TOP_SECRET_TOKEN", snippet)
        self.assertNotIn("TOP_SECRET_COOKIE", snippet)
        self.assertNotIn("SECRET_SID", snippet)
        self.assertIn("[REDACTED]", snippet)
        self.assertIn("Origin: https://scope-check.invalid", snippet)

    def test_full_local_pipeline(self):
        policy = ProgramPolicy(
            program_name="Local Integration Test",
            platform="internal",
            environment="local",
            in_scope_hosts=["127.0.0.1"],
            out_of_scope_paths=[r"^/out-of-scope-page"],
            allowed_schemes=("http",),
            allowed_methods=("GET", "HEAD", "OPTIONS"),
            rate_limit_rps=0.0,
            max_depth=2,
            max_pages=20,
            max_threads=2,
            respect_robots=True,
            scan_mode="safe",
            auth_profiles={
                "owner": {"auth_header_env": "INT_OWNER_AUTH"},
                "viewer": {"auth_header_env": "INT_VIEWER_AUTH"},
            },
        )

        # 1. Single-pass crawl + passive + safe checks
        findings, _blocked, pages, js_texts = run_audit(
            policy,
            seed_urls=[self.base_url],
            return_pages=True,
        )
        crawled_urls = {p.url for p in pages}
        self.assertFalse(any("out-of-scope-page" in u for u in crawled_urls))
        self.assertFalse(any("secret-robots-blocked" in u for u in crawled_urls))

        types = {f.type for f in findings}
        self.assertIn("Exposed JavaScript Source Map", types)
        self.assertIn("Public API Specification Exposed", types)
        self.assertIn("Potential Open Redirect", types)
        self.assertIn("Input Reflected in HTML Response (Manual Review)", types)
        self.assertIn("State-Changing Form Without Visible CSRF Token", types)
        self.assertTrue(any(f.http_evidence for f in findings))

        # 2. Endpoint discovery reusing cached JS text
        endpoints = discover_from_pages(pages, policy, js_texts=js_texts, probe_openapi=True)
        ep_urls = {e.url for e in endpoints}
        self.assertIn(f"http://127.0.0.1:{self.port}/api/profile", ep_urls)
        self.assertIn(f"http://127.0.0.1:{self.port}/api/admin", ep_urls)

        # 3. Two-role access-control diff
        env = {
            "INT_OWNER_AUTH": "Bearer owner-secret-tok",
            "INT_VIEWER_AUTH": "Bearer viewer-secret-tok",
        }
        with patch.dict(os.environ, env, clear=False):
            differ = AccessControlDiffer(policy)
            diff_leads = differ.run(
                [
                    f"http://127.0.0.1:{self.port}/api/profile",
                    f"http://127.0.0.1:{self.port}/api/admin",
                ],
                baseline_name="owner",
                compare_names=["viewer"],
            )
        # /api/profile returns identical JSON -> flagged; /api/admin returns 403 -> NOT flagged.
        self.assertEqual(len(diff_leads), 1)
        self.assertIn("/api/profile", diff_leads[0].url)

        all_findings = list(findings) + diff_leads

        # 4. Generate all 5 report formats & diff against empty baseline
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            reporter = ReportGenerator(output_dir=tmp)
            paths = reporter.generate(all_findings, "local_integration", policy_summary=policy.summary_dict())
            for fmt in ("json", "csv", "html", "pdf", "md"):
                self.assertTrue(paths[fmt].exists())
                self.assertGreater(paths[fmt].stat().st_size, 0)

            md_text = paths["md"].read_text(encoding="utf-8")
            self.assertIn("```http", md_text)
            self.assertNotIn("owner-secret-tok", md_text)
            self.assertNotIn("viewer-secret-tok", md_text)

            inv_paths = export_inventory(
                endpoints,
                json_path=tmp / "inv.json",
                txt_path=tmp / "endpoints.txt",
                policy=policy,
            )
            empty_base = tmp / "empty.json"
            empty_base.write_text(json.dumps({"findings": []}), encoding="utf-8")
            empty_inv = tmp / "empty_inv.json"
            empty_inv.write_text(json.dumps({"endpoints": []}), encoding="utf-8")

            report_diff = compare_reports(
                empty_base,
                paths["json"],
                baseline_inventory_path=empty_inv,
                current_inventory_path=inv_paths["json"],
            )
            self.assertEqual(report_diff["summary"]["new_findings"], len(all_findings))
            self.assertGreaterEqual(report_diff["summary"]["new_endpoints"], 2)


if __name__ == "__main__":
    unittest.main()
