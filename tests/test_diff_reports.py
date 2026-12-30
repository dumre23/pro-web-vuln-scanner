# tests/test_diff_reports.py
"""Offline tests for run-to-run audit report & endpoint inventory diffing."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from diff_reports import compare_reports, diff_endpoints, diff_findings, render_diff_markdown


class TestDiffReports(unittest.TestCase):
    def test_diff_findings_buckets(self):
        old = [
            {"id": "aaa", "severity": "Low", "type": "Missing HSTS", "url": "https://a.example/", "method": "GET", "parameter": []},
            {"id": "bbb", "severity": "Medium", "type": "CORS Reflection", "url": "https://a.example/api", "method": "GET", "parameter": ["Origin"]},
            {"id": "ccc", "severity": "Info", "type": "Server Version", "url": "https://a.example/", "method": "GET", "parameter": ["Server"]},
        ]
        new = [
            {"id": "aaa", "severity": "Low", "type": "Missing HSTS", "url": "https://a.example/", "method": "GET", "parameter": []},
            {"id": "bbb", "severity": "High", "type": "CORS Reflection", "url": "https://a.example/api", "method": "GET", "parameter": ["Origin"]},
            {"id": "ddd", "severity": "Medium", "type": "Open Redirect", "url": "https://a.example/login", "method": "GET", "parameter": ["next"]},
        ]
        res = diff_findings(old, new)
        self.assertEqual([x["id"] for x in res["new_findings"]], ["ddd"])
        self.assertEqual([x["id"] for x in res["resolved_findings"]], ["ccc"])
        self.assertEqual(len(res["severity_changed"]), 1)
        self.assertEqual(res["severity_changed"][0]["old_severity"], "Medium")
        self.assertEqual(res["severity_changed"][0]["new_severity"], "High")

    def test_diff_endpoints(self):
        old = [
            {"method": "GET", "url": "https://a.example/api/v1/me", "source": "openapi"},
            {"method": "GET", "url": "https://a.example/api/v1/legacy", "source": "js_bundle"},
        ]
        new = [
            {"method": "GET", "url": "https://a.example/api/v1/me", "source": "openapi"},
            {"method": "POST", "url": "https://a.example/api/v2/export", "source": "js_bundle"},
        ]
        res = diff_endpoints(old, new)
        self.assertEqual([e["url"] for e in res["new_endpoints"]], ["https://a.example/api/v2/export"])
        self.assertEqual([e["url"] for e in res["removed_endpoints"]], ["https://a.example/api/v1/legacy"])

    def test_compare_reports_and_markdown_render(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            base_r = tmp / "base.json"
            curr_r = tmp / "curr.json"
            base_i = tmp / "inv_old.json"
            curr_i = tmp / "inv_new.json"

            base_r.write_text(json.dumps({"findings": []}), encoding="utf-8")
            curr_r.write_text(
                json.dumps(
                    {
                        "findings": [
                            {
                                "id": "x1",
                                "severity": "High",
                                "type": "CORS Arbitrary Origin Reflection with Credentials",
                                "url": "https://a.example/api/me",
                                "method": "GET",
                                "parameter": ["Origin"],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            base_i.write_text(json.dumps({"endpoints": []}), encoding="utf-8")
            curr_i.write_text(
                json.dumps({"endpoints": [{"method": "GET", "url": "https://a.example/api/me", "source": "openapi"}]}),
                encoding="utf-8",
            )

            data = compare_reports(base_r, curr_r, baseline_inventory_path=base_i, current_inventory_path=curr_i)
            self.assertEqual(data["summary"]["new_findings"], 1)
            self.assertEqual(data["summary"]["new_endpoints"], 1)
            md = render_diff_markdown(data)
            self.assertIn("New Findings", md)
            self.assertIn("Newly Discovered Endpoints", md)
            self.assertIn("CORS Arbitrary Origin Reflection", md)


if __name__ == "__main__":
    unittest.main()
