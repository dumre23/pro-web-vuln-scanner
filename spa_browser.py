# spa_browser.py
"""
Optional passive headless-browser SPA crawler powered by Playwright.

Playwright is lazy-imported only when explicitly invoked, keeping standard
scans fast with zero forced browser dependencies. All browser requests are
intercepted and aborted if they violate ProgramPolicy.
"""

from __future__ import annotations

import argparse
from collections import deque
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urljoin, urlparse

from crawler import STATIC_EXTENSIONS, normalize_url
from endpoint_discovery import DiscoveredEndpoint, deduplicate_endpoints, export_inventory
from policy import ProgramPolicy, default_seed_urls


def is_playwright_available() -> bool:
    import importlib.util

    return importlib.util.find_spec("playwright") is not None


def _launch_browser(pw, channel: Optional[str] = None):
    """
    Launch headless Chromium preferring an already-installed system browser
    (Chrome -> Edge -> Playwright bundled Chromium) so no extra download is needed.
    """
    if channel and channel != "auto":
        if channel == "chromium":
            return pw.chromium.launch(headless=True)
        return pw.chromium.launch(headless=True, channel=channel)

    errors: List[str] = []
    for candidate in ("chrome", "msedge", None):
        try:
            if candidate:
                return pw.chromium.launch(headless=True, channel=candidate)
            return pw.chromium.launch(headless=True)
        except Exception as exc:
            errors.append(f"{candidate or 'chromium'}: {exc}")
    raise RuntimeError("Could not launch Chrome, Edge, or Playwright Chromium. Details:\n" + "\n".join(errors))


def capture_spa_endpoints(
    seed_urls: Sequence[str],
    policy: ProgramPolicy,
    *,
    max_pages: Optional[int] = None,
    max_depth: Optional[int] = None,
    wait_ms: int = 1200,
    browser_channel: str = "auto",
) -> Tuple[List[DiscoveredEndpoint], List[str]]:
    """
    Passively render in-scope SPA pages using Playwright and record observed
    XHR/fetch API requests plus rendered anchor/form URLs.
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError(
            "Playwright is not installed. Install optional browser support with: "
            "pip install playwright"
        ) from exc

    limit_pages = max_pages if max_pages is not None else policy.max_pages
    limit_depth = max_depth if max_depth is not None else policy.max_depth
    endpoints: List[DiscoveredEndpoint] = []
    blocked_events: List[str] = []
    visited: Set[str] = set()
    queue: deque[Tuple[str, int]] = deque((normalize_url(u), 0) for u in seed_urls)

    with sync_playwright() as pw:
        browser = _launch_browser(pw, browser_channel)
        context = browser.new_context(
            user_agent=policy.user_agent,
            ignore_https_errors=not policy.verify_tls,
            extra_http_headers=policy.build_headers(),
        )
        page = context.new_page()

        def _route_handler(route) -> None:
            req = route.request
            allowed, reason = policy.is_url_in_scope(req.url)
            if not allowed:
                blocked_events.append(f"Browser blocked {req.url}: {reason}")
                route.abort()
                return
            if not policy.is_method_allowed(req.method):
                # Allow page-initiated non-listed methods to be recorded passively, then abort.
                if req.resource_type in ("xhr", "fetch"):
                    endpoints.append(
                        DiscoveredEndpoint(
                            url=normalize_url(req.url),
                            method=req.method.upper(),
                            source="js_bundle",
                            source_url=page.url,
                        )
                    )
                blocked_events.append(f"Browser blocked method {req.method} on {req.url}")
                route.abort()
                return
            route.continue_()

        def _on_request(req) -> None:
            if req.resource_type in ("xhr", "fetch"):
                allowed, _ = policy.is_url_in_scope(req.url)
                if allowed:
                    endpoints.append(
                        DiscoveredEndpoint(
                            url=normalize_url(req.url),
                            method=req.method.upper(),
                            source="js_bundle",
                            source_url=page.url,
                        )
                    )

        page.route("**/*", _route_handler)
        page.on("request", _on_request)

        pages_rendered = 0
        while queue and pages_rendered < limit_pages:
            url, depth = queue.popleft()
            if depth > limit_depth or url in visited:
                continue
            allowed, reason = policy.is_url_in_scope(url)
            if not allowed:
                blocked_events.append(f"Skipped {url}: {reason}")
                continue
            visited.add(url)
            try:
                page.goto(url, wait_until="domcontentloaded", timeout=int(policy.request_timeout * 1000))
                page.wait_for_timeout(wait_ms)
            except Exception as exc:
                blocked_events.append(f"Browser navigation failed for {url}: {exc}")
                continue
            pages_rendered += 1

            # Capture rendered forms and anchor links.
            try:
                forms: List[Dict[str, object]] = page.eval_on_selector_all(
                    "form",
                    """els => els.map(f => ({
                        action: f.getAttribute('action') || '',
                        method: (f.getAttribute('method') || 'GET').toUpperCase(),
                        params: Array.from(f.querySelectorAll('input[name],textarea[name],select[name]')).map(i => i.name)
                    }))""",
                )
                for form in forms:
                    resolved = normalize_url(urljoin(page.url, str(form.get("action", ""))))
                    if policy.is_url_in_scope(resolved)[0]:
                        endpoints.append(
                            DiscoveredEndpoint(
                                url=resolved,
                                method=str(form.get("method", "GET")).upper(),
                                source="html_form",
                                source_url=page.url,
                                parameters=list(form.get("params", [])),
                            )
                        )
                if depth < limit_depth:
                    hrefs: List[str] = page.eval_on_selector_all(
                        "a[href]",
                        "els => els.map(a => a.href)",
                    )
                    for href in hrefs:
                        cand = normalize_url(href)
                        parsed = urlparse(cand)
                        if parsed.scheme in ("http", "https") and not parsed.path.lower().endswith(STATIC_EXTENSIONS):
                            if cand not in visited and policy.is_url_in_scope(cand)[0]:
                                queue.append((cand, depth + 1))
            except Exception:
                continue

        context.close()
        browser.close()

    return deduplicate_endpoints(endpoints), blocked_events


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Optional Playwright passive SPA endpoint capture (enforces ProgramPolicy)."
    )
    parser.add_argument("--url", help="Target seed URL (optional if --policy defines non-wildcard hosts)")
    parser.add_argument("--policy", help="Path to JSON program policy file")
    parser.add_argument("--depth", type=int, help="Override max crawl depth")
    parser.add_argument("--max-pages", type=int, help="Override max rendered pages")
    parser.add_argument("--output-dir", default="reports", help="Directory for output files")
    parser.add_argument("--output", default="spa_endpoints", help="Base filename for JSON/TXT inventory")
    parser.add_argument(
        "--browser-channel",
        choices=("auto", "chrome", "msedge", "chromium"),
        default="auto",
        help="Browser binary to launch (defaults to auto: system Chrome -> Edge -> bundled Chromium)",
    )
    args = parser.parse_args()

    if args.policy:
        policy = ProgramPolicy.from_file(args.policy)
        if args.depth is not None:
            policy.max_depth = min(policy.max_depth, args.depth)
        if args.max_pages is not None:
            policy.max_pages = min(policy.max_pages, args.max_pages)
    else:
        if not args.url:
            raise SystemExit("Error: pass --url or --policy.")
        policy = ProgramPolicy.default_for_target(args.url, max_depth=args.depth or 1, max_pages=args.max_pages or 10)

    seeds = [args.url] if args.url else default_seed_urls(policy)
    endpoints, blocked = capture_spa_endpoints(seeds, policy, browser_channel=args.browser_channel)
    out_dir = Path(args.output_dir)
    paths = export_inventory(
        endpoints,
        json_path=out_dir / f"{args.output}.json",
        txt_path=out_dir / f"{args.output}.txt",
        policy=policy,
    )
    print(f"[+] Captured {len(endpoints)} SPA endpoint(s), {len(blocked)} blocked event(s).")
    for kind, path in paths.items():
        print(f"    - {kind.upper():<4} -> {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
