# tests/test_boost_features.py
"""Offline tests for SARIF 2.1.0 export, policy pre-flight validator, and method-gated request specs."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from access_control import AccessControlDiffer, load_requests_spec
from policy import ProgramPolicy, validate_policy
from reporter import ReportGenerator
from vuln_plugins import Finding


def _resp(status=200, ct="application/json", body="", url="https://staging.example.com/api/search"):
    m = MagicMock()
    m.status_code = status
    m.headers = {"Content-Type": ct}
    m.text = body
    m.url = url
    return m


class TestBoostFeatures(unittest.TestCase):
    def test_validate_policy_flags_errors_and_env_status_without_leaking(self):
        policy = ProgramPolicy(
            program_name="Demo",
            platform="hackerone",
            environment="staging",
            in_scope_hosts=["*.staging.example.com"],
            allowed_methods=("GET", "POST"),
            rate_limit_rps=0.0,
            auth_header_env="VAL_SET_TOKEN",
            auth_profiles={"viewer": {"auth_header_env": "VAL_MISSING_TOKEN"}},
        )
        with patch.dict(os.environ, {"VAL_SET_TOKEN": "Bearer SUPER_SECRET_VALUE"}, clear=True):
            result = validate_policy(policy)

        self.assertTrue(result["ok"])
        self.assertTrue(result["env_status"]["VAL_SET_TOKEN"])
        self.assertFalse(result["env_status"]["VAL_MISSING_TOKEN"])
        self.assertNotIn("SUPER_SECRET_VALUE", json.dumps(result))
        warnings_text = " ".join(result["warnings"])
        self.assertIn("wildcards", warnings_text)
        self.assertIn("unlimited", warnings_text)
        self.assertIn("POST", warnings_text)

    def test_validate_policy_empty_scope_fails(self):
        policy = ProgramPolicy(in_scope_hosts=[])
        result = validate_policy(policy)
        self.assertFalse(result["ok"])
        self.assertTrue(result["errors"])

    def test_sarif_export_valid_structure(self):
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
            remediation="Use exact Origin allowlist.",
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            paths = ReportGenerator(tmpdir).generate([finding], "demo")
            self.assertIn("sarif", paths)
            sarif = json.loads(paths["sarif"].read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            run = sarif["runs"][0]
            self.assertEqual(len(run["results"]), 1)
            self.assertEqual(run["results"][0]["ruleId"], "cors_misconfig")
            self.assertEqual(run["results"][0]["level"], "error")
            self.assertEqual(
                run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                "https://staging.example.com/api/me",
            )

    def test_request_specs_respect_allowed_methods(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            spec_path = Path(tmpdir) / "specs.json"
            spec_path.write_text(
                json.dumps(
                    [
                        {
                            "url": "https://staging.example.com/api/search",
                            "method": "POST",
                            "json": {"query": "demo"},
                        }
                    ]
                ),
                encoding="utf-8",
            )
            specs = load_requests_spec(spec_path)

        env = {"RS_OWNER": "Bearer tok-o", "RS_VIEWER": "Bearer tok-v"}

        # Default read-only policy blocks POST.
        ro_policy = ProgramPolicy(
            in_scope_hosts=["staging.example.com"],
            allowed_schemes=("https",),
            allowed_methods=("GET", "HEAD"),
            auth_profiles={
                "owner": {"auth_header_env": "RS_OWNER"},
                "viewer": {"auth_header_env": "RS_VIEWER"},
            },
        )
        with patch.dict(os.environ, env, clear=False):
            ro_differ = AccessControlDiffer(ro_policy)
            self.assertEqual(ro_differ.run_request_specs(specs, "owner", ["viewer"]), [])
            self.assertTrue(any("Blocked POST" in e for e in ro_differ.blocked_events))

        # Policy explicitly authorizing POST allows the cross-role JSON diff.
        rw_policy = ProgramPolicy(
            in_scope_hosts=["staging.example.com"],
            allowed_schemes=("https",),
            allowed_methods=("GET", "POST"),
            auth_profiles={
                "owner": {"auth_header_env": "RS_OWNER"},
                "viewer": {"auth_header_env": "RS_VIEWER"},
            },
        )

        def fake_req(_self, method, url, json=None, **_kwargs):
            return _resp(200, "application/json", '{"items":[{"id":1,"secret":"demo"}]}', url=url)

        with patch.dict(os.environ, env, clear=False), patch("requests.Session.request", new=fake_req):
            rw_differ = AccessControlDiffer(rw_policy)
            findings = rw_differ.run_request_specs(specs, "owner", ["viewer"])

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].method, "POST")
        self.assertIn("/api/search", findings[0].url)


if __name__ == "__main__":
    unittest.main()
