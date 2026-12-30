# tests/test_endpoint_discovery.py
"""Offline tests for JS bundle and OpenAPI/Swagger endpoint discovery."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from endpoint_discovery import (
    DiscoveredEndpoint,
    build_readonly_endpoint_list,
    deduplicate_endpoints,
    export_inventory,
    extract_endpoints_from_js,
    extract_endpoints_from_openapi,
)
from policy import ProgramPolicy


class TestEndpointDiscovery(unittest.TestCase):
    def setUp(self):
        self.policy = ProgramPolicy(
            program_name="Demo",
            platform="hackerone",
            environment="staging",
            in_scope_hosts=["staging.example.com", "api.staging.example.com"],
            out_of_scope_paths=[r"/internal/secret"],
            allowed_schemes=("https",),
        )

    def test_extract_openapi_3(self):
        spec = {
            "openapi": "3.0.3",
            "servers": [{"url": "https://api.staging.example.com/v1"}],
            "security": [{"bearerAuth": []}],
            "paths": {
                "/users": {
                    "get": {
                        "parameters": [{"name": "limit", "in": "query"}],
                    },
                    "post": {},
                },
                "/users/{id}": {
                    "get": {
                        "parameters": [{"name": "id", "in": "path"}],
                    }
                },
                "/public/health": {
                    "get": {"security": []},
                },
                "/internal/secret": {
                    "get": {},
                },
            },
        }
        endpoints = extract_endpoints_from_openapi(
            json.dumps(spec),
            "https://staging.example.com/openapi.json",
            self.policy,
        )
        by_key = {(e.method, e.url): e for e in endpoints}
        self.assertIn(("GET", "https://api.staging.example.com/v1/users"), by_key)
        self.assertIn(("POST", "https://api.staging.example.com/v1/users"), by_key)
        self.assertTrue(by_key[("GET", "https://api.staging.example.com/v1/users")].requires_auth)
        self.assertEqual(by_key[("GET", "https://api.staging.example.com/v1/users")].parameters, ["limit"])
        self.assertTrue(by_key[("GET", "https://api.staging.example.com/v1/users/{id}")].has_path_params)
        self.assertFalse(by_key[("GET", "https://api.staging.example.com/v1/public/health")].requires_auth)
        # Excluded path must not appear.
        self.assertFalse(any("/internal/secret" in e.url for e in endpoints))

    def test_extract_swagger_2(self):
        spec = {
            "swagger": "2.0",
            "host": "api.staging.example.com",
            "schemes": ["https"],
            "basePath": "/v2",
            "paths": {
                "/orders": {
                    "get": {"parameters": [{"name": "status", "in": "query"}]}
                }
            },
        }
        endpoints = extract_endpoints_from_openapi(
            json.dumps(spec),
            "https://staging.example.com/swagger.json",
            self.policy,
        )
        self.assertEqual(len(endpoints), 1)
        self.assertEqual(endpoints[0].url, "https://api.staging.example.com/v2/orders")

    def test_extract_from_js_filters_noise_and_out_of_scope(self):
        js = """
        fetch("/api/v1/profile", { method: "GET" });
        fetch("/api/v1/settings", { method: "POST" });
        axios.delete("/api/v1/session");
        const g = "/graphql";
        const img = "/api/logo.png";
        const mime = "application/json";
        const ns = "http://www.w3.org/2000/svg";
        const ext = "https://other.org/api/leak";
        """
        endpoints = extract_endpoints_from_js(
            js,
            "https://staging.example.com/static/app.js",
            "https://staging.example.com/",
            self.policy,
        )
        pairs = {(e.method, e.url) for e in endpoints}
        self.assertIn(("GET", "https://staging.example.com/api/v1/profile"), pairs)
        self.assertIn(("POST", "https://staging.example.com/api/v1/settings"), pairs)
        self.assertIn(("DELETE", "https://staging.example.com/api/v1/session"), pairs)
        self.assertIn(("UNKNOWN", "https://staging.example.com/graphql"), pairs)
        # Noise & out-of-scope entries filtered.
        self.assertFalse(any("logo.png" in e.url for e in endpoints))
        self.assertFalse(any("other.org" in e.url for e in endpoints))
        self.assertFalse(any("w3.org" in e.url for e in endpoints))

    def test_readonly_export_and_deduplication(self):
        raw = [
            DiscoveredEndpoint(url="https://staging.example.com/api/users", method="GET", source="js_bundle"),
            DiscoveredEndpoint(url="https://staging.example.com/api/users", method="GET", source="openapi", parameters=["page"]),
            DiscoveredEndpoint(url="https://staging.example.com/api/users/{id}", method="GET", source="openapi", has_path_params=True),
            DiscoveredEndpoint(url="https://staging.example.com/api/users", method="POST", source="openapi"),
        ]
        deduped = deduplicate_endpoints(raw)
        self.assertEqual(len(deduped), 3)
        get_ep = [e for e in deduped if e.method == "GET" and not e.has_path_params][0]
        self.assertEqual(get_ep.source, "openapi")
        self.assertEqual(get_ep.parameters, ["page"])

        readonly = build_readonly_endpoint_list(deduped)
        self.assertEqual(readonly, ["https://staging.example.com/api/users"])

        with tempfile.TemporaryDirectory() as tmpdir:
            paths = export_inventory(
                deduped,
                json_path=Path(tmpdir) / "inv.json",
                txt_path=Path(tmpdir) / "endpoints.txt",
                policy=self.policy,
            )
            data = json.loads(paths["json"].read_text(encoding="utf-8"))
            self.assertEqual(data["summary"]["total"], 3)
            self.assertEqual(data["summary"]["readonly_get_candidates"], 1)
            txt = paths["txt"].read_text(encoding="utf-8")
            self.assertIn("https://staging.example.com/api/users", txt)
            self.assertNotIn("{id}", txt)


if __name__ == "__main__":
    unittest.main()
