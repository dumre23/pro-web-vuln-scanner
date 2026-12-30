# diff_reports.py
"""
Run-to-run diff monitor for audit reports and endpoint inventories.

Compares a baseline JSON report (and optional endpoint inventory) against a
current run to surface newly introduced findings, severity changes, resolved
items, and newly deployed in-scope endpoints.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from vuln_plugins import SEVERITY_ORDER


def _finding_key(item: Dict[str, object]) -> str:
    fid = str(item.get("id", "")).strip()
    if fid:
        return fid
    params = item.get("parameter", [])
    if isinstance(params, list):
        param_str = ",".join(sorted(str(p) for p in params))
    else:
        param_str = str(params)
    raw = f"{item.get('check_id', '')}|{item.get('url', '')}|{str(item.get('method', '')).upper()}|{param_str}|{item.get('type', '')}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def _endpoint_key(item: Dict[str, object]) -> Tuple[str, str]:
    return (str(item.get("method", "GET")).upper(), str(item.get("url", "")))


def _load_json(path: str | Path) -> Dict[str, object]:
    with Path(path).open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data


def diff_findings(
    baseline_findings: Sequence[Dict[str, object]],
    current_findings: Sequence[Dict[str, object]],
) -> Dict[str, List[Dict[str, object]]]:
    """Compare two finding lists into new, resolved, and severity_changed buckets."""
    old_map = {_finding_key(f): f for f in baseline_findings if isinstance(f, dict)}
    new_map = {_finding_key(f): f for f in current_findings if isinstance(f, dict)}

    new_items = [new_map[k] for k in new_map if k not in old_map]
    resolved_items = [old_map[k] for k in old_map if k not in new_map]

    severity_changed: List[Dict[str, object]] = []
    for k in old_map.keys() & new_map.keys():
        old_sev = str(old_map[k].get("severity", "Info"))
        new_sev = str(new_map[k].get("severity", "Info"))
        if old_sev != new_sev:
            severity_changed.append(
                {
                    "id": k,
                    "type": new_map[k].get("type", ""),
                    "url": new_map[k].get("url", ""),
                    "old_severity": old_sev,
                    "new_severity": new_sev,
                }
            )

    new_items.sort(key=lambda r: (SEVERITY_ORDER.get(str(r.get("severity", "Info")), 99), str(r.get("url", ""))))
    resolved_items.sort(key=lambda r: (SEVERITY_ORDER.get(str(r.get("severity", "Info")), 99), str(r.get("url", ""))))
    severity_changed.sort(key=lambda r: (SEVERITY_ORDER.get(str(r.get("new_severity", "Info")), 99), str(r.get("url", ""))))

    return {
        "new_findings": new_items,
        "resolved_findings": resolved_items,
        "severity_changed": severity_changed,
    }


def diff_endpoints(
    baseline_endpoints: Sequence[Dict[str, object]],
    current_endpoints: Sequence[Dict[str, object]],
) -> Dict[str, List[Dict[str, object]]]:
    """Compare two endpoint inventory lists into added and removed buckets."""
    old_map = {_endpoint_key(e): e for e in baseline_endpoints if isinstance(e, dict)}
    new_map = {_endpoint_key(e): e for e in current_endpoints if isinstance(e, dict)}

    added = [new_map[k] for k in sorted(new_map.keys() - old_map.keys())]
    removed = [old_map[k] for k in sorted(old_map.keys() - new_map.keys())]
    return {
        "new_endpoints": added,
        "removed_endpoints": removed,
    }


def render_diff_markdown(diff_data: Dict[str, object]) -> str:
    summary = diff_data.get("summary", {})
    lines = [
        "# Audit Run-to-Run Diff Summary",
        "",
        f"- **Baseline:** `{diff_data.get('baseline_file', 'N/A')}`",
        f"- **Current:** `{diff_data.get('current_file', 'N/A')}`",
        "",
        "## Overview",
        "",
        "| Metric | Count |",
        "|---|---:|",
        f"| New Findings | {summary.get('new_findings', 0)} |",
        f"| Resolved Findings | {summary.get('resolved_findings', 0)} |",
        f"| Severity Changes | {summary.get('severity_changed', 0)} |",
        f"| New Endpoints | {summary.get('new_endpoints', 0)} |",
        f"| Removed Endpoints | {summary.get('removed_endpoints', 0)} |",
        "",
    ]

    new_findings = diff_data.get("new_findings") or []
    if new_findings:
        lines.extend(["## New Findings", ""])
        for item in new_findings:
            lines.append(
                f"- **[{item.get('severity')}] {item.get('type')}** — `{item.get('method')} {item.get('url')}`"
            )
        lines.append("")

    sev_changes = diff_data.get("severity_changed") or []
    if sev_changes:
        lines.extend(["## Severity Changes", ""])
        for item in sev_changes:
            lines.append(
                f"- **{item.get('type')}** (`{item.get('url')}`): `{item.get('old_severity')}` → `{item.get('new_severity')}`"
            )
        lines.append("")

    new_endpoints = diff_data.get("new_endpoints") or []
    if new_endpoints:
        lines.extend(["## Newly Discovered Endpoints", ""])
        for ep in new_endpoints:
            lines.append(
                f"- `{ep.get('method')} {ep.get('url')}` (source: `{ep.get('source', 'unknown')}`)"
            )
        lines.append("")

    resolved = diff_data.get("resolved_findings") or []
    if resolved:
        lines.extend(["## Resolved Findings", ""])
        for item in resolved:
            lines.append(
                f"- **[{item.get('severity')}] {item.get('type')}** — `{item.get('method')} {item.get('url')}`"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def compare_reports(
    baseline_path: str | Path,
    current_path: str | Path,
    *,
    baseline_inventory_path: Optional[str | Path] = None,
    current_inventory_path: Optional[str | Path] = None,
) -> Dict[str, object]:
    baseline_doc = _load_json(baseline_path)
    current_doc = _load_json(current_path)

    finding_diff = diff_findings(
        list(baseline_doc.get("findings", [])),
        list(current_doc.get("findings", [])),
    )

    ep_diff: Dict[str, List[Dict[str, object]]] = {"new_endpoints": [], "removed_endpoints": []}
    if baseline_inventory_path and current_inventory_path:
        old_inv = _load_json(baseline_inventory_path)
        new_inv = _load_json(current_inventory_path)
        ep_diff = diff_endpoints(
            list(old_inv.get("endpoints", [])),
            list(new_inv.get("endpoints", [])),
        )

    return {
        "baseline_file": str(baseline_path),
        "current_file": str(current_path),
        "summary": {
            "new_findings": len(finding_diff["new_findings"]),
            "resolved_findings": len(finding_diff["resolved_findings"]),
            "severity_changed": len(finding_diff["severity_changed"]),
            "new_endpoints": len(ep_diff["new_endpoints"]),
            "removed_endpoints": len(ep_diff["removed_endpoints"]),
        },
        **finding_diff,
        **ep_diff,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare baseline vs current audit JSON reports (and optional endpoint inventories)."
    )
    parser.add_argument("--baseline", required=True, help="Baseline audit JSON report")
    parser.add_argument("--current", required=True, help="Current audit JSON report")
    parser.add_argument("--baseline-inventory", help="Optional baseline endpoints_inventory.json")
    parser.add_argument("--current-inventory", help="Optional current endpoints_inventory.json")
    parser.add_argument("--output-dir", default="reports", help="Output directory for diff files")
    parser.add_argument("--output", default="diff_report", help="Base filename for diff JSON/MD")
    parser.add_argument(
        "--fail-on-new",
        choices=("Critical", "High", "Medium", "Low", "Info"),
        help="Exit with code 1 if any new finding meets or exceeds this severity",
    )
    args = parser.parse_args()

    diff_data = compare_reports(
        args.baseline,
        args.current,
        baseline_inventory_path=args.baseline_inventory,
        current_inventory_path=args.current_inventory,
    )

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / f"{args.output}.json"
    md_path = out_dir / f"{args.output}.md"

    with json_path.open("w", encoding="utf-8") as handle:
        json.dump(diff_data, handle, indent=2)
    with md_path.open("w", encoding="utf-8") as handle:
        handle.write(render_diff_markdown(diff_data))

    summary = diff_data["summary"]
    print(
        f"[+] Diff complete: +{summary['new_findings']} new finding(s), "
        f"-{summary['resolved_findings']} resolved, "
        f"{summary['severity_changed']} severity change(s), "
        f"+{summary['new_endpoints']} new endpoint(s)."
    )
    print(f"    - JSON -> {json_path}")
    print(f"    - MD   -> {md_path}")

    if args.fail_on_new:
        threshold = SEVERITY_ORDER[args.fail_on_new]
        hit = any(
            SEVERITY_ORDER.get(str(f.get("severity", "Info")), 99) <= threshold
            for f in diff_data["new_findings"]
        )
        if hit:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
