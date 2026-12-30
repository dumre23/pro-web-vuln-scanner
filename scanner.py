# scanner.py
"""Unified, policy-enforced CLI web security & compliance auditor."""

from __future__ import annotations

import argparse
import threading
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional, Sequence, Tuple

import requests

from access_control import AccessControlDiffer, load_endpoints_file, load_requests_spec, load_test_ids
from crawler import PageSnapshot, WebCrawler
from endpoint_discovery import audit_openapi_auth_gaps, discover_from_pages, export_inventory
from policy import (
    AuditLogger,
    ProgramPolicy,
    RateLimiter,
    ScopeViolationError,
    default_seed_urls,
    safe_request,
    validate_policy,
)
from reporter import ReportGenerator
from spa_browser import capture_spa_endpoints, is_playwright_available
from vuln_plugins import (
    Finding,
    analyze_js_content,
    check_canary_reflection,
    check_cookie_security,
    check_cors_misconfig,
    check_csrf_forms,
    check_exposed_metadata,
    check_graphql_introspection,
    check_inline_scripts,
    check_jwt_hygiene,
    check_oauth_flow,
    check_oidc_discovery,
    check_open_redirect_canary,
    check_security_headers,
    deduplicate_findings,
)

BOUNTY_PRESET_DISABLED_CHECKS = ("security_headers", "dom_sink_review")

MAX_JS_FILES = 30
_thread_local = threading.local()


def _get_thread_session() -> requests.Session:
    session = getattr(_thread_local, "session", None)
    if session is None:
        session = requests.Session()
        _thread_local.session = session
    return session


def _fetch_and_analyze_js(
    js_url: str,
    policy: ProgramPolicy,
    rate_limiter: RateLimiter,
    audit_logger: Optional[AuditLogger] = None,
) -> Tuple[str, Optional[str], List[Finding], List[str]]:
    session = _get_thread_session()
    try:
        resp = safe_request(
            session,
            "GET",
            js_url,
            policy,
            rate_limiter,
            audit_logger=audit_logger,
            follow_redirects=True,
        )
    except (requests.RequestException, ScopeViolationError):
        return js_url, None, [], []
    if resp.status_code != 200 or not resp.text:
        return js_url, None, [], []
    js_findings, maps = analyze_js_content(js_url, resp.text)
    return js_url, resp.text, js_findings, maps


def run_audit(
    policy: ProgramPolicy,
    *,
    seed_urls: Optional[Sequence[str]] = None,
    return_pages: bool = False,
    api_urls_for_cors: Optional[Sequence[str]] = None,
    audit_logger: Optional[AuditLogger] = None,
):
    """
    Execute a policy-enforced audit across the provided seed URLs.
    Returns (deduplicated_findings, blocked_events).
    """
    targets = list(seed_urls) if seed_urls else default_seed_urls(policy)
    if not targets:
        raise ValueError("No valid seed URLs provided. Pass --url or add non-wildcard hosts to in_scope_hosts.")

    rate_limiter = RateLimiter(policy.rate_limit_rps)
    all_pages: List[PageSnapshot] = []
    seen_page_urls = set()
    blocked_events: List[str] = []

    crawler_session = requests.Session()
    for target in targets:
        allowed, reason = policy.is_url_in_scope(target)
        if not allowed:
            msg = f"Skipped seed URL {target}: {reason}"
            print(f"[!] {msg}")
            blocked_events.append(msg)
            continue

        print(f"[*] Crawling (mode={policy.scan_mode}, max_depth={policy.max_depth}, max_pages={policy.max_pages}): {target}")
        crawler = WebCrawler(
            target,
            max_depth=policy.max_depth,
            max_pages=policy.max_pages,
            policy=policy,
            rate_limiter=rate_limiter,
            audit_logger=audit_logger,
            session=crawler_session,
        )
        crawler.crawl()
        blocked_events.extend(crawler.blocked_events)
        for page in crawler.pages:
            if page.url not in seen_page_urls:
                seen_page_urls.add(page.url)
                all_pages.append(page)

    print(f"[+] Captured {len(all_pages)} in-scope page(s).")

    findings: List[Finding] = []
    js_urls: List[str] = []
    seen_js = set()

    # 1. Passive checks on captured page snapshots (zero extra requests).
    for page in all_pages:
        if policy.is_check_enabled("security_headers"):
            findings.extend(check_security_headers(page))
        if policy.is_check_enabled("cookie_security"):
            findings.extend(check_cookie_security(page))
        if policy.is_check_enabled("csrf_form_audit"):
            findings.extend(check_csrf_forms(page))
        if policy.is_check_enabled("js_secret_hygiene") or policy.is_check_enabled("dom_sink_review"):
            findings.extend(check_inline_scripts(page))
            for script_url in page.script_urls:
                if script_url not in seen_js and len(js_urls) < MAX_JS_FILES:
                    seen_js.add(script_url)
                    js_urls.append(script_url)

    # 1b. Local read-only JWT hygiene check on the researcher's own test-account token(s).
    if policy.is_check_enabled("jwt_hygiene"):
        if policy.auth_header_env and os.environ.get(policy.auth_header_env):
            findings.extend(check_jwt_hygiene(os.environ[policy.auth_header_env], policy.auth_header_env))
        for prof_name, prof_cfg in policy.auth_profiles.items():
            env_name = prof_cfg.get("auth_header_env") if isinstance(prof_cfg, dict) else None
            if env_name and os.environ.get(str(env_name)):
                findings.extend(check_jwt_hygiene(os.environ[str(env_name)], f"{prof_name}:{env_name}"))

    # 2. Fetch and statically inspect in-scope JS bundles (per-thread sessions).
    sourcemap_urls: List[str] = []
    js_texts: Dict[str, str] = {}
    if js_urls and (policy.is_check_enabled("js_secret_hygiene") or policy.is_check_enabled("dom_sink_review")):
        print(f"[*] Inspecting {len(js_urls)} in-scope JavaScript file(s)...")
        with ThreadPoolExecutor(max_workers=policy.max_threads) as executor:
            futures = [
                executor.submit(_fetch_and_analyze_js, js_url, policy, rate_limiter, audit_logger)
                for js_url in js_urls
            ]
            for future in as_completed(futures):
                fetched_url, fetched_text, js_findings, maps = future.result()
                if fetched_text is not None:
                    js_texts[fetched_url] = fetched_text
                for item in js_findings:
                    if policy.is_check_enabled(item.check_id):
                        findings.append(item)
                sourcemap_urls.extend(maps)

    # 3. Safe active checks (read-only / inert canary only; gated by policy.scan_mode == "safe").
    if policy.scan_mode == "safe" and all_pages:
        print("[*] Running safe non-destructive checks (CORS/preflight/null, OAuth/OIDC, metadata, redirect/reflection canaries)...")
        seen_origins = set()
        cors_targets = list(dict.fromkeys([p.url for p in all_pages] + list(api_urls_for_cors or [])))
        with ThreadPoolExecutor(max_workers=policy.max_threads) as executor:
            tasks = []
            if policy.is_check_enabled("cors_misconfig"):
                for cors_url in cors_targets:
                    tasks.append(
                        executor.submit(
                            check_cors_misconfig,
                            _get_thread_session(),
                            cors_url,
                            policy,
                            rate_limiter,
                            audit_logger=audit_logger,
                        )
                    )
            for page in all_pages:
                parsed_origin = f"{page.url.split('://', 1)[0]}://{page.url.split('://', 1)[1].split('/', 1)[0]}" if "://" in page.url else ""
                if parsed_origin and parsed_origin not in seen_origins:
                    seen_origins.add(parsed_origin)
                    if policy.is_check_enabled("oauth_audit"):
                        tasks.append(
                            executor.submit(
                                check_oidc_discovery,
                                _get_thread_session(),
                                parsed_origin,
                                policy,
                                rate_limiter,
                                audit_logger=audit_logger,
                            )
                        )
                # Preserve redirected entry URLs so query params (e.g. ?next=, ?redirect_uri=) are still audited.
                candidate_urls = [page.url]
                if page.requested_url and page.requested_url != page.url:
                    candidate_urls.append(page.requested_url)
                for target_url in candidate_urls:
                    if policy.is_check_enabled("oauth_audit"):
                        tasks.append(
                            executor.submit(
                                check_oauth_flow,
                                _get_thread_session(),
                                target_url,
                                policy,
                                rate_limiter,
                                audit_logger=audit_logger,
                            )
                        )
                    if policy.is_check_enabled("open_redirect_canary"):
                        tasks.append(
                            executor.submit(
                                check_open_redirect_canary,
                                _get_thread_session(),
                                target_url,
                                policy,
                                rate_limiter,
                                audit_logger=audit_logger,
                            )
                        )
                    if policy.is_check_enabled("canary_reflection"):
                        tasks.append(
                            executor.submit(
                                check_canary_reflection,
                                _get_thread_session(),
                                target_url,
                                policy,
                                rate_limiter,
                                audit_logger=audit_logger,
                            )
                        )
            for future in as_completed(tasks):
                findings.extend(future.result())

        if policy.is_check_enabled("exposed_metadata"):
            findings.extend(
                check_exposed_metadata(
                    crawler_session,
                    all_pages[0].url,
                    sourcemap_urls,
                    policy,
                    rate_limiter,
                    audit_logger=audit_logger,
                )
            )

    deduped = deduplicate_findings(findings)
    if return_pages:
        return deduped, blocked_events, all_pages, js_texts
    return deduped, blocked_events


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Policy-enforced authorized web security & bug bounty auditor."
    )
    parser.add_argument("--url", help="Target seed URL (optional when --policy defines non-wildcard in_scope_hosts)")
    parser.add_argument("--policy", help="Path to JSON program policy file (scope, rate limits, headers, mode)")
    parser.add_argument("--mode", choices=("passive", "safe"), help="Scan mode (cannot escalate beyond policy unless no policy is given)")
    parser.add_argument("--depth", type=int, help="Override max crawl depth")
    parser.add_argument("--max-pages", type=int, help="Override max crawled pages")
    parser.add_argument("--threads", type=int, help="Override max worker threads")
    parser.add_argument("--rate-limit", type=float, help="Override max requests per second")
    parser.add_argument("--output", default=None, help="Base name for report files (no extension)")
    parser.add_argument("--output-dir", default="reports", help="Directory for generated reports")
    parser.add_argument("--endpoints", help="Optional endpoints file for two-role access-control diffing")
    parser.add_argument("--requests-spec", help="Optional JSON array of {url, method, json, headers} specs for role diffing")
    parser.add_argument("--test-ids", help="Optional JSON mapping template variables to user-owned test account IDs")
    parser.add_argument("--baseline-role", default="owner", help="Baseline auth_profile name for access-control diff")
    parser.add_argument("--compare-roles", nargs="+", default=["viewer", "anon"], help="Comparison auth_profile names")
    parser.add_argument("--discover-endpoints", action="store_true", help="Export in-scope API endpoint inventory (JSON + GET-only TXT)")
    parser.add_argument("--browser-spa", action="store_true", help="Use optional Playwright headless browser for passive SPA endpoint capture")
    parser.add_argument("--audit-log", help="Optional path to append JSONL compliance audit log of outbound HTTP requests")
    parser.add_argument("--check-policy", action="store_true", help="Validate policy & env vars without sending network traffic")
    parser.add_argument("--preset", choices=("default", "bounty"), default="default", help="'bounty' suppresses commonly ineligible Info/header findings")
    return parser


def main() -> int:
    args = build_arg_parser().parse_args()

    if args.policy:
        policy = ProgramPolicy.from_file(args.policy)
        # CLI flags may only tighten policy limits, never widen scope or escalate mode past policy.
        if args.depth is not None:
            policy.max_depth = min(policy.max_depth, args.depth)
        if args.max_pages is not None:
            policy.max_pages = min(policy.max_pages, args.max_pages)
        if args.threads is not None:
            policy.max_threads = min(policy.max_threads, args.threads)
        if args.rate_limit is not None:
            policy.rate_limit_rps = min(policy.rate_limit_rps, args.rate_limit) if policy.rate_limit_rps > 0 else args.rate_limit
        if args.mode == "passive":
            policy.scan_mode = "passive"
        elif args.mode == "safe" and policy.scan_mode != "safe":
            print("[!] Policy restricts scan_mode to 'passive'; ignoring --mode safe.")
    else:
        if not args.url:
            raise SystemExit("Error: pass --url or --policy.")
        policy = ProgramPolicy.default_for_target(
            args.url,
            max_depth=args.depth if args.depth is not None else 2,
            max_pages=args.max_pages if args.max_pages is not None else 50,
            max_threads=args.threads if args.threads is not None else 4,
            rate_limit_rps=args.rate_limit if args.rate_limit is not None else 2.0,
            scan_mode=args.mode or "passive",
        )

    if args.check_policy:
        import json as _json

        check = validate_policy(policy)
        print(_json.dumps(check, indent=2))
        return 0 if check["ok"] else 1

    if args.audit_log:
        policy.audit_log_path = args.audit_log
    audit_logger = AuditLogger(policy.audit_log_path) if policy.audit_log_path else None

    if args.preset == "bounty":
        for chk in BOUNTY_PRESET_DISABLED_CHECKS:
            if chk not in policy.disabled_checks:
                policy.disabled_checks.append(chk)

    seeds = [args.url] if args.url else None
    discovered_endpoints = []
    if args.discover_endpoints or args.browser_spa:
        findings, blocked, pages, js_texts = run_audit(
            policy,
            seed_urls=seeds,
            return_pages=True,
            audit_logger=audit_logger,
        )
        discovered_endpoints = discover_from_pages(
            pages,
            policy,
            js_texts=js_texts,
            probe_openapi=(policy.scan_mode == "safe"),
            audit_logger=audit_logger,
        )
        if args.browser_spa:
            if is_playwright_available():
                print("[*] Capturing live SPA endpoints via headless Chromium (policy-enforced)...")
                spa_eps, spa_blocked = capture_spa_endpoints(seeds or default_seed_urls(policy), policy)
                discovered_endpoints.extend(spa_eps)
                blocked.extend(spa_blocked)
            else:
                print("[!] --browser-spa requested, but Playwright is not installed. Skipping browser pass.")
        inv_paths = export_inventory(
            discovered_endpoints,
            json_path=f"{args.output_dir}/endpoints_inventory.json",
            txt_path=f"{args.output_dir}/endpoints.txt",
            policy=policy,
        )
        print(f"[+] Endpoint inventory exported: {len(discovered_endpoints)} endpoint(s) -> {inv_paths['json']}, {inv_paths['txt']}")

        # Audit OpenAPI sensitive unauthenticated operations.
        if policy.is_check_enabled("openapi_auth_audit"):
            for raw_lead in audit_openapi_auth_gaps(discovered_endpoints):
                findings.append(Finding(**raw_lead))

        # Run CORS credential-leak & GraphQL introspection checks on discovered API endpoints.
        if policy.scan_mode == "safe":
            rl = RateLimiter(policy.rate_limit_rps)
            api_candidates = [
                ep.url for ep in discovered_endpoints
                if not ep.has_path_params and ep.method.upper() in ("GET", "UNKNOWN")
            ]
            graphql_candidates = [
                ep.url for ep in discovered_endpoints
                if not ep.has_path_params and "graphql" in ep.url.lower()
            ]
            with ThreadPoolExecutor(max_workers=policy.max_threads) as executor:
                futs = []
                if policy.is_check_enabled("cors_misconfig"):
                    for api_url in dict.fromkeys(api_candidates):
                        futs.append(
                            executor.submit(
                                check_cors_misconfig,
                                _get_thread_session(),
                                api_url,
                                policy,
                                rl,
                                audit_logger=audit_logger,
                            )
                        )
                if policy.is_check_enabled("graphql_introspection"):
                    for gql_url in dict.fromkeys(graphql_candidates):
                        futs.append(
                            executor.submit(
                                check_graphql_introspection,
                                _get_thread_session(),
                                gql_url,
                                policy,
                                rl,
                                audit_logger=audit_logger,
                            )
                        )
                for fut in as_completed(futs):
                    findings.extend(fut.result())
        findings = deduplicate_findings(findings)
    else:
        findings, blocked = run_audit(policy, seed_urls=seeds, audit_logger=audit_logger)

    if audit_logger:
        for ev in blocked:
            audit_logger.record(decision="blocked", method="POLICY", url="", reason=ev)

    if (args.endpoints or args.requests_spec) and policy.is_check_enabled("access_control_diff"):
        test_ids = load_test_ids(args.test_ids) if args.test_ids else None
        differ = AccessControlDiffer(policy, audit_logger=audit_logger)
        diff_findings: List[Finding] = []
        if args.endpoints:
            extra_endpoints = load_endpoints_file(args.endpoints)
            print(f"[*] Running two-role access-control diff on {len(extra_endpoints)} endpoint(s)...")
            diff_findings.extend(
                differ.run(
                    extra_endpoints,
                    baseline_name=args.baseline_role,
                    compare_names=args.compare_roles,
                    test_ids=test_ids,
                )
            )
        if args.requests_spec:
            specs = load_requests_spec(args.requests_spec)
            print(f"[*] Running method-gated access-control diff on {len(specs)} request spec(s)...")
            diff_findings.extend(
                differ.run_request_specs(
                    specs,
                    baseline_name=args.baseline_role,
                    compare_names=args.compare_roles,
                    test_ids=test_ids,
                )
            )
        findings = deduplicate_findings(list(findings) + diff_findings)
        blocked.extend(differ.blocked_events)

    print(f"\n[+] Audit complete: {len(findings)} finding(s), {len(blocked)} out-of-scope/blocked event(s).")
    if blocked:
        print(f"    (Sample policy guard event: {blocked[0]})")

    reporter = ReportGenerator(output_dir=args.output_dir)
    target_label = args.output or args.url or policy.program_name
    paths = reporter.generate(findings, target_label, policy_summary=policy.summary_dict())
    print("[+] Reports generated:")
    for fmt, path in paths.items():
        print(f"    - {fmt.upper():<4} -> {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
