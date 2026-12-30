# policy.py
"""Program policy, scope enforcement, rate limiting, and safe HTTP helpers."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import urljoin, urlparse

import requests

ALLOWED_SCAN_MODES = ("passive", "safe")
DEFAULT_ALLOWED_METHODS = ("GET", "HEAD", "OPTIONS")
DEFAULT_ALLOWED_SCHEMES = ("https", "http")


def _normalize_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


def _host_matches_pattern(host: str, pattern: str) -> bool:
    """Match an exact hostname or wildcard (*.example.com) safely."""
    host = _normalize_host(host)
    pattern = _normalize_host(pattern)
    if not host or not pattern:
        return False

    if pattern.startswith("*."):
        suffix = pattern[2:]
        if not suffix:
            return False
        # Matches subdomains only (e.g., api.example.com) and avoids evilexample.com.
        return host.endswith("." + suffix)

    return host == pattern


class RateLimiter:
    """Thread-safe minimum-interval rate limiter."""

    def __init__(self, requests_per_second: float = 2.0):
        self.requests_per_second = max(0.0, float(requests_per_second))
        self._min_interval = 1.0 / self.requests_per_second if self.requests_per_second > 0 else 0.0
        self._lock = threading.Lock()
        self._last_request_time = 0.0

    def wait(self) -> None:
        if self._min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_request_time
            delay = self._min_interval - elapsed
            if delay > 0:
                time.sleep(delay)
            self._last_request_time = time.monotonic()


class AuditLogger:
    """Thread-safe append-only JSONL logger of outbound HTTP decisions (no secrets logged)."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def record(
        self,
        *,
        decision: str,
        method: str,
        url: str,
        status_code: Optional[int] = None,
        duration_ms: Optional[float] = None,
        reason: str = "",
    ) -> None:
        entry = {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "decision": decision,
            "method": method.upper(),
            "url": url,
        }
        if status_code is not None:
            entry["status_code"] = status_code
        if duration_ms is not None:
            entry["duration_ms"] = round(duration_ms, 2)
        if reason:
            entry["reason"] = reason
        line = json.dumps(entry, separators=(",", ":"))
        with self._lock, self.path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")


@dataclass
class ProgramPolicy:
    """Represents a bug bounty program's authorized testing rules."""

    program_name: str = "Unnamed Authorized Program"
    platform: str = "custom"
    environment: str = "staging"
    researcher_handle: str = ""
    in_scope_hosts: List[str] = field(default_factory=list)
    out_of_scope_hosts: List[str] = field(default_factory=list)
    out_of_scope_paths: List[str] = field(default_factory=list)
    allowed_schemes: Tuple[str, ...] = DEFAULT_ALLOWED_SCHEMES
    allowed_methods: Tuple[str, ...] = DEFAULT_ALLOWED_METHODS
    rate_limit_rps: float = 2.0
    max_depth: int = 2
    max_pages: int = 50
    max_threads: int = 4
    request_timeout: float = 10.0
    verify_tls: bool = True
    respect_robots: bool = True
    user_agent: str = "AuthorizedBugBountyAuditor/1.0"
    required_headers: Dict[str, str] = field(default_factory=dict)
    auth_header_env: Optional[str] = None
    cookie_env: Optional[str] = None
    auth_profiles: Dict[str, Dict[str, object]] = field(default_factory=dict)
    scan_mode: str = "passive"
    audit_log_path: Optional[str] = None
    enabled_checks: Optional[List[str]] = None
    disabled_checks: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.in_scope_hosts = [_normalize_host(h) for h in self.in_scope_hosts if h.strip()]
        self.out_of_scope_hosts = [_normalize_host(h) for h in self.out_of_scope_hosts if h.strip()]
        self.allowed_schemes = tuple(s.lower().strip() for s in self.allowed_schemes)
        self.allowed_methods = tuple(m.upper().strip() for m in self.allowed_methods)
        self.disabled_checks = [c.strip() for c in self.disabled_checks if c.strip()]
        if self.enabled_checks is not None:
            self.enabled_checks = [c.strip() for c in self.enabled_checks if c.strip()]
        if self.scan_mode not in ALLOWED_SCAN_MODES:
            raise ValueError(
                f"Invalid scan_mode '{self.scan_mode}'. Allowed values: {', '.join(ALLOWED_SCAN_MODES)}"
            )
        self._compiled_excluded_paths = [re.compile(p) for p in self.out_of_scope_paths if p.strip()]
        if self.rate_limit_rps < 0:
            raise ValueError("rate_limit_rps must be >= 0")
        if self.max_depth < 0:
            raise ValueError("max_depth must be >= 0")
        if self.max_pages < 1:
            raise ValueError("max_pages must be >= 1")
        if self.max_threads < 1:
            raise ValueError("max_threads must be >= 1")

    @classmethod
    def default_for_target(
        cls,
        target_url: str,
        *,
        max_depth: int = 2,
        max_pages: int = 50,
        max_threads: int = 4,
        rate_limit_rps: float = 2.0,
        scan_mode: str = "passive",
    ) -> "ProgramPolicy":
        parsed = urlparse(target_url)
        host = parsed.hostname or ""
        if not host:
            raise ValueError(f"Could not determine hostname from target URL: {target_url}")
        return cls(
            program_name=f"Single-target audit ({host})",
            platform="custom",
            environment="unknown",
            in_scope_hosts=[host],
            max_depth=max_depth,
            max_pages=max_pages,
            max_threads=max_threads,
            rate_limit_rps=rate_limit_rps,
            scan_mode=scan_mode,
        )

    @classmethod
    def from_file(cls, path: str | Path) -> "ProgramPolicy":
        policy_path = Path(path)
        with policy_path.open("r", encoding="utf-8") as handle:
            raw = json.load(handle)
        if not isinstance(raw, dict):
            raise ValueError("Policy file must contain a JSON object.")

        return cls(
            program_name=str(raw.get("program_name", "Unnamed Authorized Program")),
            platform=str(raw.get("platform", "custom")),
            environment=str(raw.get("environment", "staging")),
            researcher_handle=str(raw.get("researcher_handle", "")),
            in_scope_hosts=list(raw.get("in_scope_hosts", [])),
            out_of_scope_hosts=list(raw.get("out_of_scope_hosts", [])),
            out_of_scope_paths=list(raw.get("out_of_scope_paths", [])),
            allowed_schemes=tuple(raw.get("allowed_schemes", DEFAULT_ALLOWED_SCHEMES)),
            allowed_methods=tuple(raw.get("allowed_methods", DEFAULT_ALLOWED_METHODS)),
            rate_limit_rps=float(raw.get("rate_limit_rps", 2.0)),
            max_depth=int(raw.get("max_depth", 2)),
            max_pages=int(raw.get("max_pages", 50)),
            max_threads=int(raw.get("max_threads", 4)),
            request_timeout=float(raw.get("request_timeout", 10.0)),
            verify_tls=bool(raw.get("verify_tls", True)),
            respect_robots=bool(raw.get("respect_robots", True)),
            user_agent=str(raw.get("user_agent", "AuthorizedBugBountyAuditor/1.0")),
            required_headers=dict(raw.get("required_headers", {})),
            auth_header_env=raw.get("auth_header_env"),
            cookie_env=raw.get("cookie_env"),
            auth_profiles=dict(raw.get("auth_profiles", {})),
            scan_mode=str(raw.get("scan_mode", "passive")),
            audit_log_path=raw.get("audit_log_path"),
            enabled_checks=list(raw["enabled_checks"]) if raw.get("enabled_checks") is not None else None,
            disabled_checks=list(raw.get("disabled_checks", [])),
        )

    def is_check_enabled(self, check_id: str) -> bool:
        if check_id in self.disabled_checks:
            return False
        if self.enabled_checks is not None:
            return check_id in self.enabled_checks
        return True

    def is_method_allowed(self, method: str) -> bool:
        return method.upper().strip() in self.allowed_methods

    def is_url_in_scope(self, url: str) -> Tuple[bool, str]:
        """Validate a URL against scheme, host allow/deny lists, and excluded paths."""
        if not url:
            return False, "empty URL"

        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        if scheme not in self.allowed_schemes:
            return False, f"disallowed scheme '{scheme}'"

        host = _normalize_host(parsed.hostname or "")
        if not host:
            return False, "missing hostname"

        # If an IP literal is used, require it to be explicitly listed in scope.
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            is_ip = False

        if any(_host_matches_pattern(host, pattern) for pattern in self.out_of_scope_hosts):
            return False, f"host '{host}' matches out_of_scope_hosts"

        if not self.in_scope_hosts:
            return False, "in_scope_hosts is empty"

        in_scope = any(
            (host == pattern if is_ip else _host_matches_pattern(host, pattern))
            for pattern in self.in_scope_hosts
        )
        if not in_scope:
            return False, f"host '{host}' is not in in_scope_hosts"

        path = parsed.path or "/"
        for regex in self._compiled_excluded_paths:
            if regex.search(path):
                return False, f"path '{path}' matches excluded pattern '{regex.pattern}'"

        return True, "ok"

    def build_headers(self, extra_headers: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        headers: Dict[str, str] = {"User-Agent": self.user_agent}
        if self.researcher_handle:
            headers.setdefault("X-Bug-Bounty-Researcher", self.researcher_handle)
        headers.update(self.required_headers)

        if self.auth_header_env:
            auth_val = os.environ.get(self.auth_header_env)
            if auth_val:
                headers["Authorization"] = auth_val

        if self.cookie_env:
            cookie_val = os.environ.get(self.cookie_env)
            if cookie_val:
                headers["Cookie"] = cookie_val

        if extra_headers:
            headers.update(extra_headers)
        return headers

    def summary_dict(self) -> Dict[str, object]:
        return {
            "program_name": self.program_name,
            "platform": self.platform,
            "environment": self.environment,
            "researcher_handle": self.researcher_handle,
            "in_scope_hosts": list(self.in_scope_hosts),
            "out_of_scope_hosts": list(self.out_of_scope_hosts),
            "out_of_scope_paths": list(self.out_of_scope_paths),
            "allowed_methods": list(self.allowed_methods),
            "rate_limit_rps": self.rate_limit_rps,
            "scan_mode": self.scan_mode,
            "auth_profiles": sorted(self.auth_profiles.keys()),
            "max_depth": self.max_depth,
            "max_pages": self.max_pages,
        }


class ScopeViolationError(PermissionError):
    """Raised when a request would violate the configured ProgramPolicy."""


def safe_request(
    session: requests.Session,
    method: str,
    url: str,
    policy: ProgramPolicy,
    rate_limiter: Optional[RateLimiter] = None,
    *,
    audit_logger: Optional[AuditLogger] = None,
    headers: Optional[Dict[str, str]] = None,
    follow_redirects: bool = True,
    max_redirects: int = 5,
    **kwargs,
) -> requests.Response:
    """
    Execute an HTTP request while enforcing ProgramPolicy on the initial URL
    and every redirect hop.
    """
    method_upper = method.upper().strip()
    if not policy.is_method_allowed(method_upper):
        reason = f"Blocked method '{method_upper}' for {url} (allowed: {', '.join(policy.allowed_methods)})"
        if audit_logger:
            audit_logger.record(decision="blocked", method=method_upper, url=url, reason=reason)
        raise ScopeViolationError(reason)

    current_url = url
    merged_headers = policy.build_headers(headers)
    timeout = kwargs.pop("timeout", policy.request_timeout)
    verify = kwargs.pop("verify", policy.verify_tls)
    kwargs.pop("allow_redirects", None)

    for _hop in range(max_redirects + 1):
        allowed, reason = policy.is_url_in_scope(current_url)
        if not allowed:
            if audit_logger:
                audit_logger.record(decision="blocked", method=method_upper, url=current_url, reason=reason)
            raise ScopeViolationError(f"Blocked request to {current_url}: {reason}")

        if rate_limiter:
            rate_limiter.wait()

        started = time.monotonic()
        response = session.request(
            method_upper,
            current_url,
            headers=merged_headers,
            timeout=timeout,
            verify=verify,
            allow_redirects=False,
            **kwargs,
        )
        duration_ms = (time.monotonic() - started) * 1000.0
        if audit_logger:
            audit_logger.record(
                decision="allowed",
                method=method_upper,
                url=current_url,
                status_code=response.status_code,
                duration_ms=duration_ms,
            )

        if not follow_redirects or response.status_code not in (301, 302, 303, 307, 308):
            return response

        location = response.headers.get("Location")
        if not location:
            return response

        next_url = urljoin(current_url, location)
        allowed_next, next_reason = policy.is_url_in_scope(next_url)
        if not allowed_next:
            if audit_logger:
                audit_logger.record(
                    decision="blocked",
                    method=method_upper,
                    url=next_url,
                    reason=f"redirect from {current_url}: {next_reason}",
                )
            raise ScopeViolationError(
                f"Blocked out-of-scope redirect from {current_url} to {next_url}: {next_reason}"
            )
        current_url = next_url
        # Clear body/method on 303 redirects
        if response.status_code == 303 and method_upper not in ("GET", "HEAD"):
            method_upper = "GET"
            kwargs.pop("data", None)
            kwargs.pop("json", None)

    return response


def default_seed_urls(policy: ProgramPolicy, explicit_url: Optional[str] = None) -> List[str]:
    """Return initial seed URLs derived from explicit --url or in_scope_hosts."""
    if explicit_url:
        return [explicit_url]
    seeds: List[str] = []
    for host in policy.in_scope_hosts:
        if host.startswith("*."):
            continue
        scheme = "https" if "https" in policy.allowed_schemes else policy.allowed_schemes[0]
        seeds.append(f"{scheme}://{host}/")
    return seeds


def validate_policy(policy: ProgramPolicy) -> Dict[str, object]:
    """
    Pre-flight check for a ProgramPolicy before sending any network traffic.
    Reports configuration errors, warnings, and whether referenced auth env vars
    are currently set (never returns secret values).
    """
    errors: List[str] = []
    warnings: List[str] = []
    env_status: Dict[str, bool] = {}

    if not policy.in_scope_hosts:
        errors.append("in_scope_hosts is empty — no requests will be permitted.")
    elif not default_seed_urls(policy):
        warnings.append("in_scope_hosts contains only wildcards — you must pass --url when running.")

    if not policy.allowed_methods:
        errors.append("allowed_methods is empty.")

    if not policy.verify_tls:
        warnings.append("verify_tls is disabled — only use this on trusted local/staging environments.")

    if policy.rate_limit_rps == 0:
        warnings.append("rate_limit_rps is 0 (unlimited) — confirm your authorized program permits unthrottled traffic.")
    elif policy.rate_limit_rps > 10:
        warnings.append(f"rate_limit_rps is {policy.rate_limit_rps} (>10 req/s) — verify this stays within program limits.")

    if any(m in ("POST", "PUT", "PATCH", "DELETE") for m in policy.allowed_methods):
        warnings.append(
            f"State-changing HTTP method(s) enabled ({', '.join(policy.allowed_methods)}) — confirm program authorization."
        )

    if policy.auth_header_env:
        env_status[policy.auth_header_env] = bool(os.environ.get(policy.auth_header_env, "").strip())
        if not env_status[policy.auth_header_env]:
            warnings.append(f"Environment variable '{policy.auth_header_env}' is not set.")

    if policy.cookie_env:
        env_status[policy.cookie_env] = bool(os.environ.get(policy.cookie_env, "").strip())
        if not env_status[policy.cookie_env]:
            warnings.append(f"Environment variable '{policy.cookie_env}' is not set.")

    for prof_name, raw_cfg in policy.auth_profiles.items():
        if not isinstance(raw_cfg, dict) or raw_cfg.get("unauthenticated"):
            continue
        for key in ("auth_header_env", "cookie_env"):
            env_name = raw_cfg.get(key)
            if env_name:
                is_set = bool(os.environ.get(str(env_name), "").strip())
                env_status[str(env_name)] = is_set
                if not is_set:
                    warnings.append(f"Profile '{prof_name}' env var '{env_name}' is not set.")

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "env_status": env_status,
        "summary": policy.summary_dict(),
    }


def _cli_validate() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Validate a JSON program policy file before scanning.")
    parser.add_argument("--policy", required=True, help="Path to JSON program policy file")
    args = parser.parse_args()

    policy = ProgramPolicy.from_file(args.policy)
    result = validate_policy(policy)
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(_cli_validate())
