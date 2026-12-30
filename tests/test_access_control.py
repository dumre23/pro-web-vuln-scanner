# tests/test_access_control.py
"""Offline tests for the authorized two-role access-control diff module."""

from __future__ import annotations

import json
import os
import unittest
from unittest.mock import MagicMock, patch

from access_control import AccessControlDiffer, AuthProfile, compare_responses
from policy import ProgramPolicy


def _resp(status=200, ct="application/json", body=""):
    mock = MagicMock()
    mock.status_code = status
    mock.headers = {"Content-Type": ct}
    mock.text = body
    mock.url = "https://staging.example.com/api/profile"
    return mock


class TestAccessControlDiff(unittest.TestCase):
    def setUp(self):
        self.owner = AuthProfile(name="owner", auth_header_env="TEST_OWNER_TOKEN")
        self.viewer = AuthProfile(name="viewer", auth_header_env="TEST_VIEWER_TOKEN")
        self.anon = AuthProfile(name="anon", unauthenticated=True)
        self.policy = ProgramPolicy(
            program_name="Demo",
            platform="hackerone",
            environment="staging",
            in_scope_hosts=["staging.example.com"],
            out_of_scope_paths=[r"^/admin/delete"],
            allowed_schemes=("https",),
            allowed_methods=("GET", "HEAD"),
            auth_header_env="TEST_GLOBAL_AUTH",
            auth_profiles={
                "owner": {"auth_header_env": "TEST_OWNER_TOKEN"},
                "viewer": {"auth_header_env": "TEST_VIEWER_TOKEN"},
                "anon": {"unauthenticated": True},
            },
        )

    def test_403_or_401_properly_blocked(self):
        owner_body = json.dumps({"user": "alice", "role": "admin", "email": "alice@example.com"})
        self.assertIsNone(
            compare_responses(
                "https://staging.example.com/api/admin",
                self.owner,
                (200, "application/json", owner_body),
                self.viewer,
                (403, "application/json", '{"error":"forbidden"}'),
            )
        )
        self.assertIsNone(
            compare_responses(
                "https://staging.example.com/api/admin",
                self.owner,
                (200, "application/json", owner_body),
                self.anon,
                (401, "application/json", '{"error":"unauthorized"}'),
            )
        )

    def test_login_html_vs_api_json_ignored(self):
        owner_body = json.dumps({"user": "alice", "role": "admin"})
        login_html = "<html><body><form action='/login'><input name='user'></form></body></html>"
        self.assertIsNone(
            compare_responses(
                "https://staging.example.com/api/admin",
                self.owner,
                (200, "application/json", owner_body),
                self.anon,
                (200, "text/html", login_html),
            )
        )

    def test_identical_json_ignores_volatile_fields_and_flags_severity(self):
        body_owner = json.dumps({"user": "alice", "org": "acme", "plan": "enterprise", "request_id": "111", "timestamp": "2026-01-01T00:00:00Z"})
        body_same = json.dumps({"user": "alice", "org": "acme", "plan": "enterprise", "request_id": "999", "timestamp": "2026-01-01T00:00:05Z"})

        f_role = compare_responses(
            "https://staging.example.com/api/items",
            self.owner,
            (200, "application/json", body_owner),
            self.viewer,
            (200, "application/json", body_same),
        )
        self.assertIsNotNone(f_role)
        self.assertEqual(f_role.severity, "Medium")
        self.assertTrue(f_role.needs_manual_review)

        f_anon = compare_responses(
            "https://staging.example.com/api/items",
            self.owner,
            (200, "application/json", body_owner),
            self.anon,
            (200, "application/json", body_same),
        )
        self.assertIsNotNone(f_anon)
        self.assertEqual(f_anon.severity, "High")

    def test_partial_json_schema_overlap(self):
        body_a = json.dumps({"id": 1, "owner": "alice", "email": "alice@example.com", "tier": "enterprise"})
        body_b = json.dumps({"id": 2, "owner": "bob", "email": "bob@other.org", "tier": "free"})
        finding = compare_responses(
            "https://staging.example.com/api/account",
            self.owner,
            (200, "application/json", body_a),
            self.viewer,
            (200, "application/json", body_b),
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.severity, "Low")
        self.assertIn("Schema", finding.type)

    def test_missing_env_credentials_skips_cleanly(self):
        differ = AccessControlDiffer(self.policy)
        with patch.dict(os.environ, {}, clear=True):
            findings = differ.run(
                ["https://staging.example.com/api/profile"],
                baseline_name="owner",
                compare_names=["viewer", "anon"],
            )
        self.assertEqual(findings, [])
        self.assertEqual(len(differ.skipped_profiles), 1)

    def test_unauthenticated_profile_strips_global_policy_auth(self):
        seen_headers = []

        def fake_request(_self, method, url, headers=None, **_kwargs):
            seen_headers.append(dict(headers or {}))
            body = json.dumps({"secret_setting": "enabled", "org_id": "42"})
            return _resp(200, "application/json", body)

        env = {
            "TEST_GLOBAL_AUTH": "Bearer should-not-leak-to-anon",
            "TEST_OWNER_TOKEN": "Bearer owner-tok",
        }
        differ = AccessControlDiffer(self.policy)
        with patch.dict(os.environ, env, clear=True), patch("requests.Session.request", new=fake_request):
            findings = differ.run(
                [
                    "https://staging.example.com/api/settings",
                    "https://other.org/out-of-scope",
                    "https://staging.example.com/admin/delete",
                ],
                baseline_name="owner",
                compare_names=["anon"],
            )

        # Only the single in-scope endpoint was fetched (owner + anon = 2 requests).
        self.assertEqual(len(seen_headers), 2)
        self.assertEqual(seen_headers[0].get("Authorization"), "Bearer owner-tok")
        self.assertNotIn("Authorization", seen_headers[1])
        self.assertNotIn("Cookie", seen_headers[1])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "High")
        self.assertEqual(len(differ.blocked_events), 2)


if __name__ == "__main__":
    unittest.main()
