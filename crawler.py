# crawler.py
"""Iterative, policy-enforced BFS crawler with single-pass page snapshotting."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, urldefrag, urlencode, urljoin, urlparse, urlunparse
from urllib.robotparser import RobotFileParser

import requests
from bs4 import BeautifulSoup

from form_extractor import parse_form
from policy import AuditLogger, ProgramPolicy, RateLimiter, ScopeViolationError, safe_request

STATIC_EXTENSIONS = (
    ".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp",
    ".css", ".js", ".mjs", ".ico", ".pdf", ".zip", ".gz", ".tar",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".webm", ".avi", ".mp3", ".wav",
)


@dataclass
class PageSnapshot:
    """Single-pass snapshot captured during crawling (avoids double-fetching)."""

    url: str
    status_code: int
    headers: Dict[str, str]
    content_type: str
    body: str
    requested_url: str = ""
    forms: List[Dict] = field(default_factory=list)
    script_urls: List[str] = field(default_factory=list)
    inline_scripts: List[str] = field(default_factory=list)
    set_cookies: List[str] = field(default_factory=list)


def normalize_url(url: str) -> str:
    """Canonicalize URL (scheme/host case, default ports, fragment, query ordering)."""
    url_no_frag = urldefrag(url.strip())[0]
    parsed = urlparse(url_no_frag)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port

    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None

    netloc = f"{host}:{port}" if port else host
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")

    query = ""
    if parsed.query:
        query_items = sorted(parse_qsl(parsed.query, keep_blank_values=True))
        query = urlencode(query_items, doseq=True)

    return urlunparse((scheme, netloc, path, "", query, ""))


def _extract_set_cookies(response: requests.Response) -> List[str]:
    """Extract all Set-Cookie header lines without collapsing duplicates."""
    raw = getattr(response, "raw", None)
    headers = getattr(raw, "headers", None)
    if headers is not None:
        if hasattr(headers, "getlist"):
            values = headers.getlist("Set-Cookie")
            if values:
                return list(values)
        if hasattr(headers, "get_all"):
            values = headers.get_all("Set-Cookie")
            if values:
                return list(values)
    header = response.headers.get("Set-Cookie")
    return [header] if header else []


class WebCrawler:
    """Policy-compliant iterative BFS web crawler."""

    def __init__(
        self,
        base_url: str,
        max_depth: int = 2,
        *,
        policy: Optional[ProgramPolicy] = None,
        rate_limiter: Optional[RateLimiter] = None,
        session: Optional[requests.Session] = None,
        audit_logger: Optional[AuditLogger] = None,
        max_pages: Optional[int] = None,
        max_retries: int = 2,
    ):
        self.policy = policy or ProgramPolicy.default_for_target(
            base_url, max_depth=max_depth, max_pages=max_pages or 50
        )
        self.base_url = normalize_url(base_url)
        self.max_depth = max_depth
        self.max_pages = max_pages if max_pages is not None else self.policy.max_pages
        self.max_retries = max_retries
        self.rate_limiter = rate_limiter or RateLimiter(self.policy.rate_limit_rps)
        self.audit_logger = audit_logger
        self.session = session or requests.Session()

        self.visited: Set[str] = set()
        self.discovered_urls: List[str] = []
        self.pages: List[PageSnapshot] = []
        self.blocked_events: List[str] = []
        self._robots: Optional[RobotFileParser] = None

    def normalize_url(self, url: str) -> str:
        return normalize_url(url)

    def is_valid_crawl_target(self, url: str) -> bool:
        parsed = urlparse(url)
        if parsed.scheme.lower() not in ("http", "https"):
            return False
        path_lower = (parsed.path or "/").lower()
        if path_lower.endswith(STATIC_EXTENSIONS):
            return False
        allowed, _reason = self.policy.is_url_in_scope(url)
        return allowed

    def _load_robots(self) -> None:
        if not self.policy.respect_robots:
            return
        parsed = urlparse(self.base_url)
        robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
        allowed, _ = self.policy.is_url_in_scope(robots_url)
        if not allowed:
            return
        try:
            resp = safe_request(
                self.session,
                "GET",
                robots_url,
                self.policy,
                self.rate_limiter,
                audit_logger=self.audit_logger,
                follow_redirects=False,
            )
            if resp.status_code == 200 and "text/plain" in resp.headers.get("Content-Type", "").lower():
                parser = RobotFileParser()
                parser.parse(resp.text.splitlines())
                self._robots = parser
        except (requests.RequestException, ScopeViolationError):
            self._robots = None

    def _allowed_by_robots(self, url: str) -> bool:
        if self._robots is None:
            return True
        return self._robots.can_fetch(self.policy.user_agent, url)

    def _fetch_page(self, url: str) -> Optional[requests.Response]:
        for attempt in range(self.max_retries + 1):
            try:
                return safe_request(
                    self.session,
                    "GET",
                    url,
                    self.policy,
                    self.rate_limiter,
                    audit_logger=self.audit_logger,
                    follow_redirects=True,
                )
            except ScopeViolationError as exc:
                self.blocked_events.append(str(exc))
                return None
            except requests.RequestException:
                if attempt >= self.max_retries:
                    return None
        return None

    def crawl(self) -> List[str]:
        """Crawl in-scope HTML pages using iterative BFS and populate self.pages."""
        self._load_robots()
        queue: deque[Tuple[str, int]] = deque([(self.base_url, 0)])

        while queue and len(self.pages) < self.max_pages:
            raw_url, depth = queue.popleft()
            url = normalize_url(raw_url)
            if depth > self.max_depth or url in self.visited:
                continue

            allowed, reason = self.policy.is_url_in_scope(url)
            if not allowed:
                self.blocked_events.append(f"Skipped {url}: {reason}")
                continue
            if not self._allowed_by_robots(url):
                self.blocked_events.append(f"Skipped by robots.txt: {url}")
                continue

            self.visited.add(url)
            response = self._fetch_page(url)
            if response is None:
                continue

            final_url = normalize_url(getattr(response, "url", url) or url)
            content_type = response.headers.get("Content-Type", "")
            headers_dict = dict(response.headers)
            set_cookies = _extract_set_cookies(response)

            snapshot = PageSnapshot(
                url=final_url,
                status_code=response.status_code,
                headers=headers_dict,
                content_type=content_type,
                body=response.text if "text/html" in content_type.lower() else "",
                requested_url=url,
                set_cookies=set_cookies,
            )

            if "text/html" in content_type.lower() and snapshot.body:
                soup = BeautifulSoup(snapshot.body, "lxml")
                snapshot.forms = [parse_form(form, final_url) for form in soup.find_all("form")]

                for script in soup.find_all("script"):
                    src = script.attrs.get("src")
                    if src:
                        script_url = normalize_url(urljoin(final_url, src))
                        script_allowed, _ = self.policy.is_url_in_scope(script_url)
                        if script_allowed and script_url not in snapshot.script_urls:
                            snapshot.script_urls.append(script_url)
                    elif script.string and script.string.strip():
                        snapshot.inline_scripts.append(script.string)

                if depth < self.max_depth:
                    for tag in soup.find_all("a", href=True):
                        candidate = normalize_url(urljoin(final_url, tag["href"]))
                        if candidate not in self.visited and self.is_valid_crawl_target(candidate):
                            queue.append((candidate, depth + 1))

            self.pages.append(snapshot)
            self.discovered_urls.append(final_url)

        return self.discovered_urls
