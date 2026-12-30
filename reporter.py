# reporter.py
"""Hardened multi-format reporter with HackerOne/Bugcrowd Markdown export."""

from __future__ import annotations

import csv
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence
from xml.sax.saxutils import escape as xml_escape

from jinja2 import Environment, FileSystemLoader
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from vuln_plugins import SEVERITY_ORDER, Finding

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
CSV_FIELDS = [
    "id", "severity", "confidence", "type", "check_id", "cwe", "owasp",
    "url", "method", "parameter", "needs_manual_review", "evidence",
    "remediation", "timestamp",
]


def sanitize_filename(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name.strip())
    return cleaned.strip("._") or "scan_report"


def sanitize_csv_cell(value: object) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _normalize_items(vulnerabilities: Sequence[object]) -> List[Dict[str, object]]:
    normalized: List[Dict[str, object]] = []
    for item in vulnerabilities:
        if isinstance(item, Finding):
            normalized.append(item.to_dict())
        elif isinstance(item, dict):
            row = dict(item)
            params = row.get("parameter", [])
            if isinstance(params, str):
                row["parameter"] = [params] if params else []
            row.setdefault("id", "")
            row.setdefault("severity", "Info")
            row.setdefault("confidence", "Low")
            row.setdefault("check_id", "")
            row.setdefault("cwe", "")
            row.setdefault("owasp", "")
            row.setdefault("evidence", row.get("payload", ""))
            row.setdefault("http_evidence", "")
            row.setdefault("curl_repro", "")
            row.setdefault("cvss_vector", "")
            row.setdefault("description", "")
            row.setdefault("remediation", "")
            row.setdefault("needs_manual_review", True)
            row.setdefault("timestamp", "")
            normalized.append(row)
    return sorted(normalized, key=lambda r: (SEVERITY_ORDER.get(str(r["severity"]), 99), str(r["type"])))


def _severity_counts(rows: Iterable[Dict[str, object]]) -> Dict[str, int]:
    counter = Counter(str(r.get("severity", "Info")) for r in rows)
    return {sev: counter.get(sev, 0) for sev in ("Critical", "High", "Medium", "Low", "Info")}


class ReportGenerator:
    def __init__(self, output_dir: str | Path = "reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        # autoescape=True prevents target-controlled strings from executing in HTML reports.
        self.env = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)), autoescape=True)

    def generate(
        self,
        vulnerabilities: Sequence[object],
        target: str,
        *,
        policy_summary: Optional[Dict[str, object]] = None,
    ) -> Dict[str, Path]:
        rows = _normalize_items(vulnerabilities)
        counts = _severity_counts(rows)
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        base_name = f"{sanitize_filename(target)}_{timestamp}"

        paths = {
            "json": self.output_dir / f"{base_name}.json",
            "csv": self.output_dir / f"{base_name}.csv",
            "html": self.output_dir / f"{base_name}.html",
            "pdf": self.output_dir / f"{base_name}.pdf",
            "md": self.output_dir / f"{base_name}.md",
            "sarif": self.output_dir / f"{base_name}.sarif",
        }

        self._save_json(rows, counts, paths["json"], target, timestamp, policy_summary)
        self._save_csv(rows, paths["csv"])
        self._save_html(rows, counts, paths["html"], target, timestamp, policy_summary)
        self._save_pdf(rows, counts, paths["pdf"], target, timestamp, policy_summary)
        self._save_markdown(rows, counts, paths["md"], target, timestamp, policy_summary)
        self._save_sarif(rows, paths["sarif"], target, timestamp)
        return paths

    def _save_json(
        self,
        rows: List[Dict[str, object]],
        counts: Dict[str, int],
        path: Path,
        target: str,
        timestamp: str,
        policy_summary: Optional[Dict[str, object]],
    ) -> None:
        payload = {
            "target": target,
            "timestamp_utc": timestamp,
            "policy": policy_summary or {},
            "summary": {"total": len(rows), "by_severity": counts},
            "findings": rows,
        }
        with path.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)

    def _save_csv(self, rows: List[Dict[str, object]], path: Path) -> None:
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
            writer.writeheader()
            for row in rows:
                params = row.get("parameter", [])
                params_str = ", ".join(params) if isinstance(params, list) else str(params)
                writer.writerow(
                    {
                        field: sanitize_csv_cell(params_str if field == "parameter" else row.get(field, ""))
                        for field in CSV_FIELDS
                    }
                )

    def _save_html(
        self,
        rows: List[Dict[str, object]],
        counts: Dict[str, int],
        path: Path,
        target: str,
        timestamp: str,
        policy_summary: Optional[Dict[str, object]],
    ) -> None:
        template = self.env.get_template("report_template.html")
        rendered = template.render(
            vulnerabilities=rows,
            counts=counts,
            target=target,
            timestamp=timestamp,
            policy=policy_summary or {},
        )
        with path.open("w", encoding="utf-8") as handle:
            handle.write(rendered)

    def _save_pdf(
        self,
        rows: List[Dict[str, object]],
        counts: Dict[str, int],
        path: Path,
        target: str,
        timestamp: str,
        policy_summary: Optional[Dict[str, object]],
    ) -> None:
        doc = SimpleDocTemplate(str(path), pagesize=landscape(A4))
        styles = getSampleStyleSheet()
        body_style = styles["BodyText"]
        body_style.fontSize = 8
        body_style.leading = 10

        elements = [
            Paragraph("Authorized Web Security Audit Report", styles["Title"]),
            Paragraph(f"<b>Target:</b> {xml_escape(target)}", styles["Normal"]),
            Paragraph(f"<b>Timestamp (UTC):</b> {xml_escape(timestamp)}", styles["Normal"]),
        ]
        if policy_summary:
            elements.append(
                Paragraph(
                    f"<b>Program:</b> {xml_escape(str(policy_summary.get('program_name', '')))} "
                    f"({xml_escape(str(policy_summary.get('platform', '')))} / "
                    f"{xml_escape(str(policy_summary.get('environment', '')))})",
                    styles["Normal"],
                )
            )
        summary_line = " | ".join(f"{k}: {v}" for k, v in counts.items())
        elements.append(Paragraph(f"<b>Summary:</b> {xml_escape(summary_line)}", styles["Normal"]))
        elements.append(Spacer(1, 12))

        if not rows:
            elements.append(Paragraph("No findings recorded.", styles["Normal"]))
        else:
            table_data = [["Severity", "Type", "URL", "Method", "Param(s)", "Evidence"]]
            for row in rows:
                params = row.get("parameter", [])
                params_str = ", ".join(params) if isinstance(params, list) else str(params)
                table_data.append(
                    [
                        Paragraph(xml_escape(str(row.get("severity", ""))), body_style),
                        Paragraph(xml_escape(str(row.get("type", ""))), body_style),
                        Paragraph(xml_escape(str(row.get("url", ""))), body_style),
                        Paragraph(xml_escape(str(row.get("method", ""))), body_style),
                        Paragraph(xml_escape(params_str), body_style),
                        Paragraph(xml_escape(str(row.get("evidence", ""))[:300]), body_style),
                    ]
                )

            table = Table(table_data, colWidths=[60, 130, 180, 50, 100, 220], repeatRows=1)
            table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f2a4a")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, 0), 9),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.whitesmoke, colors.HexColor("#eef2f6")]),
                    ]
                )
            )
            elements.append(table)

        doc.build(elements)

    def _save_markdown(
        self,
        rows: List[Dict[str, object]],
        counts: Dict[str, int],
        path: Path,
        target: str,
        timestamp: str,
        policy_summary: Optional[Dict[str, object]],
    ) -> None:
        """Export HackerOne/Bugcrowd-ready Markdown draft for manual review & submission."""
        lines: List[str] = [
            f"# Security Audit Report Draft — {target}",
            "",
            f"- **Generated (UTC):** `{timestamp}`",
        ]
        if policy_summary:
            lines.extend(
                [
                    f"- **Program:** {policy_summary.get('program_name', 'N/A')}",
                    f"- **Platform / Environment:** `{policy_summary.get('platform', 'N/A')}` / `{policy_summary.get('environment', 'N/A')}`",
                    f"- **Scan Mode:** `{policy_summary.get('scan_mode', 'passive')}`",
                    f"- **Rate Limit:** `{policy_summary.get('rate_limit_rps', 'N/A')}` req/sec",
                    f"- **In-Scope Hosts:** {', '.join(f'`{h}`' for h in policy_summary.get('in_scope_hosts', []))}",
                ]
            )

        lines.extend(
            [
                "",
                "## Severity Summary",
                "",
                "| Critical | High | Medium | Low | Info | Total |",
                "|---:|---:|---:|---:|---:|---:|",
                f"| {counts['Critical']} | {counts['High']} | {counts['Medium']} | {counts['Low']} | {counts['Info']} | {len(rows)} |",
                "",
                "> **Submission Reminder:** Always verify findings manually, confirm program eligibility (many programs mark missing headers/informational items out of scope), and attach clean redacted HTTP request/response logs before submitting.",
                "",
            ]
        )

        if not rows:
            lines.append("No findings recorded during this run.")
        else:
            lines.append("## Findings")
            lines.append("")
            for idx, row in enumerate(rows, 1):
                params = row.get("parameter", [])
                params_str = ", ".join(params) if isinstance(params, list) else str(params)
                review_flag = "Yes — verify before submitting" if row.get("needs_manual_review") else "No"
                lines.extend(
                    [
                        f"### {idx}. [{row.get('severity')}] {row.get('type')}",
                        "",
                        f"- **Finding ID:** `{row.get('id')}`",
                        f"- **Confidence:** `{row.get('confidence')}` | **Manual Review Needed:** {review_flag}",
                        f"- **CWE / OWASP:** `{row.get('cwe') or 'N/A'}` / `{row.get('owasp') or 'N/A'}`",
                        f"- **Indicative CVSS 3.1:** `{row.get('cvss_vector') or 'N/A'}` *(verify against program impact)*",
                        f"- **Affected Asset:** `{row.get('method')} {row.get('url')}`",
                        f"- **Parameter(s):** `{params_str or 'N/A'}`",
                        "",
                        "**Summary**",
                        f"{row.get('description') or 'N/A'}",
                        "",
                        "**Sanitized Evidence**",
                        f"> {row.get('evidence') or 'N/A'}",
                        "",
                    ]
                )
                http_ev = str(row.get("http_evidence", "")).strip()
                if http_ev:
                    lines.extend(
                        [
                            "**Sanitized HTTP Exchange**",
                            "```http",
                            http_ev,
                            "```",
                            "",
                        ]
                    )
                curl_cmd = str(row.get("curl_repro", "")).strip()
                if curl_cmd:
                    lines.extend(
                        [
                            "**Sanitized Repro Command**",
                            "```bash",
                            curl_cmd,
                            "```",
                            "",
                        ]
                    )
                lines.extend(
                    [
                        "**Remediation**",
                        f"{row.get('remediation') or 'N/A'}",
                        "",
                        "---",
                        "",
                    ]
                )

        with path.open("w", encoding="utf-8") as handle:
            handle.write("\n".join(lines))

    def _save_sarif(
        self,
        rows: List[Dict[str, object]],
        path: Path,
        target: str,
        timestamp: str,
    ) -> None:
        """Export findings as SARIF 2.1.0 for CI/CD, GitHub Code Scanning, and IDE viewers."""
        level_map = {
            "Critical": "error",
            "High": "error",
            "Medium": "warning",
            "Low": "note",
            "Info": "note",
        }
        rules_by_id: Dict[str, Dict[str, object]] = {}
        results: List[Dict[str, object]] = []

        for row in rows:
            rule_id = str(row.get("check_id") or "general_finding")
            sev = str(row.get("severity", "Info"))
            level = level_map.get(sev, "note")
            if rule_id not in rules_by_id:
                rule_entry: Dict[str, object] = {
                    "id": rule_id,
                    "shortDescription": {"text": str(row.get("type", rule_id))},
                    "defaultConfiguration": {"level": level},
                    "properties": {"tags": ["security", str(row.get("cwe", "")), str(row.get("owasp", ""))]},
                }
                if row.get("remediation"):
                    rule_entry["help"] = {"text": str(row["remediation"])}
                rules_by_id[rule_id] = rule_entry

            msg_parts = [str(row.get("type", "")), str(row.get("evidence", ""))]
            if row.get("cvss_vector"):
                msg_parts.append(f"CVSS: {row['cvss_vector']}")
            results.append(
                {
                    "ruleId": rule_id,
                    "level": level,
                    "message": {"text": " | ".join(p for p in msg_parts if p)},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": str(row.get("url", target))},
                            }
                        }
                    ],
                    "properties": {
                        "finding_id": str(row.get("id", "")),
                        "severity": sev,
                        "confidence": str(row.get("confidence", "")),
                        "method": str(row.get("method", "")),
                        "cwe": str(row.get("cwe", "")),
                        "needs_manual_review": bool(row.get("needs_manual_review", True)),
                    },
                }
            )

        sarif_doc = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "AuthorizedBugBountyAuditor",
                            "version": "1.0.0",
                            "rules": list(rules_by_id.values()),
                        }
                    },
                    "invocations": [{"executionSuccessful": True, "endTimeUtc": timestamp}],
                    "results": results,
                }
            ],
        }
        with path.open("w", encoding="utf-8") as handle:
            json.dump(sarif_doc, handle, indent=2)
