# endpoint_discovery.py
"""
Passive API endpoint inventory builder from OpenAPI/Swagger specs and JS bundles.

Strictly read-only and enforced by ProgramPolicy so all exported endpoints stay
within authorized program scope. Produces both a structured JSON inventory and
a GET-only endpoints.txt list ready for access_control.py.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urljoin, urlparse

import requests

from crawler import PageSnapshot, WebCrawler, normalize_url
from policy import AuditLogger, ProgramPolicy, RateLimiter, ScopeViolationError, default_seed_urls, safe_request

OPENAPI_CANDIDATE_PATHS = (
    "openapi.json",
    "swagger.json",
    "v1/openapi.json",
    "v2/openapi.json",
    "v3/api-docs",
    "api/openapi.json",
    "api/swagger.json",
    "api-docs",
)
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}

IGNORED_EXTENSIONS = (
    ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
    ".ico", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".map", ".mp4", ".mp3",
    ".pdf", ".zip", ".gz",
)
IGNORED_MIME_PREFIXES = (
    "/text/", "/application/", "/image/", "/audio/", "/video/", "/font/", "/multipart/",
)
PATH_TEMPLATE_PATTERN = re.compile(r"(\{[^}]+\}|\$\{[^}]+\}|/:[A-Za-z_][A-Za-z0-9_]*)")

# Capture axios.<method>("path")
AXIOS_CALL_PATTERN = re.compile(
    r"""\baxios\.(get|post|put|patch|delete|head|options)\s*\(\s*["'`]([^"'`\s]+)["'`]""",
    re.IGNORECASE,
)
# Capture fetch("path", { method: "POST" }) (method optional)
FETCH_CALL_PATTERN = re.compile(
    r"""\bfetch\s*\(\s*["'`]([^"'`\s]+)["'`](?:\s*,\s*\{[^}]{0,250}?method\s*:\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["'])?""",
    re.IGNORECASE | re.DOTALL,
)
# Capture quoted API-like paths
API_PATH_PATTERN = re.compile(
    r"""["'`](\/(?:api|v\d+|rest|graphql|auth|admin|users?|accounts?|org|orgs|settings|internal|webhooks?|billing)(?:\/[A-Za-z0-9._\-{}:]+)*\/?)["'`]""",
    re.IGNORECASE,
)


@dataclass
class DiscoveredEndpoint:
    url: str
    method: str = "GET"
    source: str = "js_bundle"
    source_url: str = ""
    parameters: List[str] = field(default_factory=list)
    requires_auth: Optional[bool] = None
    has_path_params: bool = False

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def _is_noise_path(raw: str) -> bool:
    if not raw or len(raw) > 200:
        return True
    if any(ch in raw for ch in (" ", "\n", "\r", "\t", "<", ">", "\\")):
        return True
    lower = raw.lower()
    if lower.startswith(("data:", "javascript:", "mailto:", "tel:", "//")):
        return True
    if "w3.org" in lower or "schemas.xmlsoap.org" in lower:
        return True
    if any(lower.startswith(prefix) for prefix in IGNORED_MIME_PREFIXES):
        return True
    parsed_path = urlparse(raw).path.lower()
    if parsed_path.endswith(IGNORED_EXTENSIONS):
        return True
    return False


def _resolve_and_check_scope(
    raw: str,
    base_origin: str,
    policy: ProgramPolicy,
) -> Optional[str]:
    if _is_noise_path(raw):
        return None
    full_url = urljoin(base_origin, raw)
    parsed = urlparse(full_url)
    if parsed.scheme.lower() not in ("http", "https"):
        return None
    # Preserve {id} placeholders verbatim instead of percent-encoding them away.
    has_template = bool(PATH_TEMPLATE_PATTERN.search(raw))
    check_url = full_url if not has_template else PATH_TEMPLATE_PATTERN.sub("/placeholder", full_url)
    allowed, _ = policy.is_url_in_scope(check_url)
    if not allowed:
        return None
    return full_url if has_template else normalize_url(full_url)


def extract_endpoints_from_openapi(
    spec_text: str,
    spec_url: str,
    policy: ProgramPolicy,
) -> List[DiscoveredEndpoint]:
    """Parse OpenAPI 3.x or Swagger 2.0 JSON into scoped DiscoveredEndpoint records."""
    try:
        spec = json.loads(spec_text)
    except (ValueError, TypeError):
        return []
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        return []

    parsed_spec = urlparse(spec_url)
    spec_origin = f"{parsed_spec.scheme}://{parsed_spec.netloc}/"

    base_url = spec_origin
    if "openapi" in spec:
        servers = spec.get("servers") or []
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            srv_url = str(servers[0].get("url", "")).strip()
            if srv_url:
                base_url = urljoin(spec_origin, srv_url)
    elif "swagger" in spec:
        host = str(spec.get("host") or parsed_spec.netloc).strip()
        schemes = spec.get("schemes") or [parsed_spec.scheme or "https"]
        base_path = str(spec.get("basePath") or "/").strip()
        scheme = schemes[0] if isinstance(schemes, list) and schemes else "https"
        base_url = f"{scheme}://{host}{base_path}"

    if not base_url.endswith("/"):
        base_url += "/"

    global_security = bool(spec.get("security"))
    endpoints: List[DiscoveredEndpoint] = []

    for path_str, path_item in spec["paths"].items():
        if not isinstance(path_str, str) or not isinstance(path_item, dict):
            continue
        rel_path = path_str.lstrip("/")
        resolved = _resolve_and_check_scope(rel_path, base_url, policy)
        if not resolved:
            continue

        path_level_params: List[str] = []
        for param in path_item.get("parameters") or []:
            if isinstance(param, dict) and param.get("name"):
                path_level_params.append(str(param["name"]))

        has_template = bool(PATH_TEMPLATE_PATTERN.search(path_str))
        for key, op in path_item.items():
            method = str(key).lower()
            if method not in HTTP_METHODS or not isinstance(op, dict):
                continue

            params = list(path_level_params)
            for param in op.get("parameters") or []:
                if isinstance(param, dict) and param.get("name"):
                    name = str(param["name"])
                    if name not in params:
                        params.append(name)

            # Determine auth requirement from operation-level or global security.
            if "security" in op:
                requires_auth = bool(op["security"])
            else:
                requires_auth = global_security if "security" in spec else None

            endpoints.append(
                DiscoveredEndpoint(
                    url=resolved,
                    method=method.upper(),
                    source="openapi",
                    source_url=spec_url,
                    parameters=params,
                    requires_auth=requires_auth,
                    has_path_params=has_template,
                )
            )

    return endpoints


def extract_endpoints_from_js(
    js_text: str,
    js_url: str,
    base_origin: str,
    policy: ProgramPolicy,
    *,
    source: str = "js_bundle",
) -> List[DiscoveredEndpoint]:
    """Statically extract in-scope API-like routes from JavaScript content."""
    if not js_text:
        return []

    found: Dict[Tuple[str, str], DiscoveredEndpoint] = {}

    def _add(raw_path: str, method: str) -> None:
        resolved = _resolve_and_check_scope(raw_path, base_origin, policy)
        if not resolved:
            return
        method_up = method.upper()
        key = (method_up, resolved)
        if key not in found:
            found[key] = DiscoveredEndpoint(
                url=resolved,
                method=method_up,
                source=source,
                source_url=js_url,
                has_path_params=bool(PATH_TEMPLATE_PATTERN.search(raw_path)),
            )

    for method, raw_path in AXIOS_CALL_PATTERN.findall(js_text):
        _add(raw_path, method)

    for raw_path, method in FETCH_CALL_PATTERN.findall(js_text):
        _add(raw_path, method or "UNKNOWN")

    for raw_path in API_PATH_PATTERN.findall(js_text):
        _add(raw_path, "UNKNOWN")

    return list(found.values())


def deduplicate_endpoints(endpoints: Iterable[DiscoveredEndpoint]) -> List[DiscoveredEndpoint]:
    """Deduplicate by (method, url), preferring richer sources (openapi > js_bundle > html_form)."""
    priority = {"openapi": 0, "js_bundle": 1, "inline_js": 2, "html_form": 3}
    best: Dict[Tuple[str, str], DiscoveredEndpoint] = {}
    for ep in endpoints:
        key = (ep.method.upper(), ep.url)
        existing = best.get(key)
        if existing is None or priority.get(ep.source, 9) < priority.get(existing.source, 9):
            best[key] = ep
        elif existing is not None and ep.parameters:
            merged = list(dict.fromkeys(existing.parameters + ep.parameters))
            existing.parameters = merged
    return sorted(best.values(), key=lambda e: (e.url, e.method))


SENSITIVE_API_KEYWORDS = (
    "/admin", "/users", "/user", "/accounts", "/account", "/profile",
    "/billing", "/invoices", "/export", "/roles", "/permissions",
    "/audit", "/settings", "/keys", "/tokens", "/internal", "/org",
)


def audit_openapi_auth_gaps(endpoints: Sequence[DiscoveredEndpoint]) -> List[Dict[str, object]]:
    """
    Flag OpenAPI operations explicitly marked unauthenticated (requires_auth=False)
    whose paths suggest sensitive resources when other operations in the spec
    require authentication. Returned as Finding-compatible dicts to avoid circular imports.
    """
    openapi_eps = [e for e in endpoints if e.source == "openapi"]
    if not openapi_eps:
        return []
    any_authenticated = any(e.requires_auth is True for e in openapi_eps)
    if not any_authenticated:
        return []

    leads: List[Dict[str, object]] = []
    for ep in openapi_eps:
        if ep.requires_auth is not False:
            continue
        path_lower = (urlparse(ep.url).path or "/").lower()
        if any(kw in path_lower for kw in SENSITIVE_API_KEYWORDS):
            leads.append(
                {
                    "type": "OpenAPI Sensitive Operation Marked Unauthenticated",
                    "check_id": "openapi_auth_audit",
                    "severity": "Medium",
                    "confidence": "Medium",
                    "cwe": "CWE-306",
                    "owasp": "A01:2021 Broken Access Control",
                    "url": ep.url,
                    "method": ep.method,
                    "parameter": list(ep.parameters),
                    "evidence": f"Spec '{ep.source_url}' sets empty/no security requirement on {ep.method} {ep.url}.",
                    "description": (
                        "This endpoint resembles a sensitive resource and is documented without an auth requirement "
                        "while sibling operations enforce security schemes. Confirm server-side access control manually."
                    ),
                    "remediation": "Verify authentication and authorization middleware is applied to this route and update the OpenAPI spec.",
                    "needs_manual_review": True,
                }
            )
    return leads


def build_readonly_endpoint_list(endpoints: Sequence[DiscoveredEndpoint]) -> List[str]:
    """Return concrete, parameter-free GET/UNKNOWN URLs suitable for access_control.py."""
    urls: Set[str] = set()
    for ep in endpoints:
        if ep.has_path_params:
            continue
        if ep.method.upper() not in ("GET", "UNKNOWN"):
            continue
        urls.add(ep.url)
    return sorted(urls)


def export_inventory(
    endpoints: Sequence[DiscoveredEndpoint],
    *,
    json_path: str | Path,
    txt_path: Optional[str | Path] = None,
    policy: Optional[ProgramPolicy] = None,
) -> Dict[str, Path]:
    """Write structured JSON inventory and optional GET-only endpoints.txt."""
    deduped = deduplicate_endpoints(endpoints)
    readonly_urls = build_readonly_endpoint_list(deduped)
    by_source = dict(Counter(e.source for e in deduped))
    by_method = dict(Counter(e.method for e in deduped))

    out_paths: Dict[str, Path] = {}
    jpath = Path(json_path)
    jpath.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "policy": policy.summary_dict() if policy else {},
        "summary": {
            "total": len(deduped),
            "readonly_get_candidates": len(readonly_urls),
            "by_source": by_source,
            "by_method": by_method,
        },
        "endpoints": [e.to_dict() for e in deduped],
    }
    with jpath.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
    out_paths["json"] = jpath

    if txt_path is not None:
        tpath = Path(txt_path)
        tpath.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            "# Auto-generated in-scope GET endpoint candidates (manual review recommended)",
            *readonly_urls,
        ]
        with tpath.open("w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        out_paths["txt"] = tpath

    return out_paths


def discover_from_pages(
    pages: Sequence[PageSnapshot],
    policy: ProgramPolicy,
    *,
    session: Optional[requests.Session] = None,
    rate_limiter: Optional[RateLimiter] = None,
    js_texts: Optional[Dict[str, str]] = None,
    probe_openapi: bool = True,
    audit_logger: Optional[AuditLogger] = None,
) -> List[DiscoveredEndpoint]:
    """Build an endpoint inventory from already-crawled PageSnapshots."""
    if not pages:
        return []

    limiter = rate_limiter or RateLimiter(policy.rate_limit_rps)
    client = session or requests.Session()
    endpoints: List[DiscoveredEndpoint] = []
    seen_origins: Set[str] = set()
    seen_js: Set[str] = set()

    for page in pages:
        parsed = urlparse(page.url)
        origin = f"{parsed.scheme}://{parsed.netloc}/"
        seen_origins.add(origin)

        for form in page.forms:
            action = form.get("action", "")
            method = str(form.get("method", "GET")).upper()
            resolved = _resolve_and_check_scope(action, origin, policy)
            if resolved:
                endpoints.append(
                    DiscoveredEndpoint(
                        url=resolved,
                        method=method,
                        source="html_form",
                        source_url=page.url,
                        parameters=[inp["name"] for inp in form.get("inputs", []) if inp.get("name")],
                    )
                )

        if page.inline_scripts:
            combined = "\n".join(page.inline_scripts)
            endpoints.extend(extract_endpoints_from_js(combined, page.url, origin, policy, source="inline_js"))

        for script_url in page.script_urls:
            if script_url in seen_js:
                continue
            seen_js.add(script_url)
            content = js_texts.get(script_url) if js_texts is not None else None
            if content is None:
                try:
                    resp = safe_request(
                        client,
                        "GET",
                        script_url,
                        policy,
                        limiter,
                        audit_logger=audit_logger,
                        follow_redirects=True,
                    )
                    if resp.status_code == 200:
                        content = resp.text
                except (requests.RequestException, ScopeViolationError):
                    continue
            if content:
                endpoints.extend(extract_endpoints_from_js(content, script_url, origin, policy, source="js_bundle"))

    if probe_openapi:
        for origin in sorted(seen_origins):
            for path in OPENAPI_CANDIDATE_PATHS:
                spec_url = urljoin(origin, path)
                allowed, _ = policy.is_url_in_scope(spec_url)
                if not allowed:
                    continue
                try:
                    resp = safe_request(
                        client,
                        "GET",
                        spec_url,
                        policy,
                        limiter,
                        audit_logger=audit_logger,
                        follow_redirects=False,
                    )
                except (requests.RequestException, ScopeViolationError):
                    continue
                if resp.status_code != 200:
                    continue
                ct = resp.headers.get("Content-Type", "").lower()
                if "json" not in ct and not resp.text.lstrip().startswith("{"):
                    continue
                if '"openapi"' in resp.text[:4000].lower() or '"swagger"' in resp.text[:4000].lower():
                    endpoints.extend(extract_endpoints_from_openapi(resp.text, spec_url, policy))

    return deduplicate_endpoints(endpoints)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build an in-scope API endpoint inventory from OpenAPI specs and JS bundles."
    )
    parser.add_argument("--url", help="Target seed URL (optional if --policy lists non-wildcard hosts)")
    parser.add_argument("--policy", help="Path to JSON program policy file")
    parser.add_argument("--depth", type=int, help="Override max crawl depth")
    parser.add_argument("--max-pages", type=int, help="Override max crawled pages")
    parser.add_argument("--output-dir", default="reports", help="Directory for output files")
    parser.add_argument("--output", default="endpoints", help="Base filename for JSON/TXT inventory")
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
        policy = ProgramPolicy.default_for_target(
            args.url,
            max_depth=args.depth if args.depth is not None else 2,
            max_pages=args.max_pages if args.max_pages is not None else 30,
        )

    seeds = [args.url] if args.url else default_seed_urls(policy)
    rate_limiter = RateLimiter(policy.rate_limit_rps)
    session = requests.Session()
    pages: List[PageSnapshot] = []

    for seed in seeds:
        crawler = WebCrawler(seed, max_depth=policy.max_depth, max_pages=policy.max_pages, policy=policy, rate_limiter=rate_limiter, session=session)
        crawler.crawl()
        pages.extend(crawler.pages)

    endpoints = discover_from_pages(pages, policy, session=session, rate_limiter=rate_limiter)
    out_dir = Path(args.output_dir)
    paths = export_inventory(
        endpoints,
        json_path=out_dir / f"{args.output}.json",
        txt_path=out_dir / f"{args.output}.txt",
        policy=policy,
    )
    print(f"[+] Discovered {len(endpoints)} unique in-scope endpoint(s).")
    for kind, path in paths.items():
        print(f"    - {kind.upper():<4} -> {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
