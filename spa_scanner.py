# spa_scanner.py
"""CLI-driven passive SPA analyzer reusing ProgramPolicy and vuln_plugins."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import List
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup

from crawler import PageSnapshot
from policy import ProgramPolicy, RateLimiter, ScopeViolationError, safe_request
from vuln_plugins import (
    Finding,
    analyze_js_content,
    check_cookie_security,
    check_cors_misconfig,
    check_exposed_metadata,
    check_inline_scripts,
    check_security_headers,
    deduplicate_findings,
)


def analyze_spa_vulnerabilities(
    base_url: str,
    *,
    policy: ProgramPolicy | None = None,
    max_js_files: int = 20,
) -> List[Finding]:
    """Analyze an authorized SPA target for headers, CORS, JS hygiene, and source maps."""
    active_policy = policy or ProgramPolicy.default_for_target(base_url, scan_mode="safe")
    rate_limiter = RateLimiter(active_policy.rate_limit_rps)
    session = requests.Session()
    findings: List[Finding] = []
    sourcemap_urls: List[str] = []

    try:
        response = safe_request(session, "GET", base_url, active_policy, rate_limiter, follow_redirects=True)
    except (requests.RequestException, ScopeViolationError) as exc:
        print(f"[!] Could not fetch {base_url}: {exc}")
        return []

    content_type = response.headers.get("Content-Type", "")
    soup = BeautifulSoup(response.text, "lxml") if "text/html" in content_type.lower() else None
    inline_scripts = [
        s.string for s in soup.find_all("script", src=False) if s.string and s.string.strip()
    ] if soup else []

    snapshot = PageSnapshot(
        url=getattr(response, "url", base_url) or base_url,
        status_code=response.status_code,
        headers=dict(response.headers),
        content_type=content_type,
        body=response.text if soup else "",
        inline_scripts=inline_scripts,
    )

    findings.extend(check_security_headers(snapshot))
    findings.extend(check_cookie_security(snapshot))
    findings.extend(check_inline_scripts(snapshot))

    if soup:
        script_urls: List[str] = []
        for script in soup.find_all("script", src=True):
            js_url = urljoin(snapshot.url, script["src"])
            allowed, _ = active_policy.is_url_in_scope(js_url)
            if allowed and js_url not in script_urls and len(script_urls) < max_js_files:
                script_urls.append(js_url)

        for js_url in script_urls:
            try:
                js_resp = safe_request(session, "GET", js_url, active_policy, rate_limiter, follow_redirects=True)
                if js_resp.status_code == 200:
                    js_findings, maps = analyze_js_content(js_url, js_resp.text)
                    findings.extend(js_findings)
                    sourcemap_urls.extend(maps)
            except (requests.RequestException, ScopeViolationError):
                continue

    if active_policy.scan_mode == "safe":
        findings.extend(check_cors_misconfig(session, snapshot.url, active_policy, rate_limiter))
        findings.extend(check_exposed_metadata(session, snapshot.url, sourcemap_urls, active_policy, rate_limiter))

    return deduplicate_findings(findings)


def main() -> int:
    parser = argparse.ArgumentParser(description="Passive SPA security analyzer (authorized targets only).")
    parser.add_argument("--url", required=True, help="Target SPA URL")
    parser.add_argument("--policy", help="Optional JSON program policy file")
    parser.add_argument("--output", default="reports/spa_scan_results.json", help="Output JSON file path")
    args = parser.parse_args()

    policy = ProgramPolicy.from_file(args.policy) if args.policy else None
    findings = analyze_spa_vulnerabilities(args.url, policy=policy)

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as handle:
        json.dump([f.to_dict() for f in findings], handle, indent=2)

    print(f"[+] SPA analysis complete: {len(findings)} finding(s) written to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
