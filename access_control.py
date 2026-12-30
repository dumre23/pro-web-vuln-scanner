# access_control.py
"""
Authorized two-role access-control response diffing (read-only GET).

Compares responses for the same in-scope endpoints across two or more
test-account profiles you own (credentials loaded strictly from environment
variables) to flag potential broken access control for manual verification.
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from urllib.parse import urlparse

import requests

from policy import AuditLogger, ProgramPolicy, RateLimiter, ScopeViolationError, safe_request
from reporter import ReportGenerator
from vuln_plugins import Finding, deduplicate_findings, format_http_evidence

PRIVILEGED_PATH_KEYWORDS = (
    "/admin", "/internal", "/manage", "/roles", "/permissions",
    "/audit", "/billing", "/invoices", "/export", "/org", "/staff",
    "/system", "/config", "/settings", "/keys", "/tokens",
)
TEMPLATE_VAR_PATTERN = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")

VOLATILE_JSON_KEYS = {
    "timestamp", "time", "server_time", "created_at", "updated_at",
    "request_id", "trace_id", "correlation_id", "nonce", "csrf",
    "csrf_token", "expires_in", "etag", "date", "now",
}

NONCE_OR_TOKEN_PATTERN = re.compile(
    r"""(name=["'](?:csrf|xsrf|_token|authenticity_token)["'][^>]*value=["'])[^"']+(["'])""",
    re.IGNORECASE,
)


@dataclass
class AuthProfile:
    """Named test-account identity backed solely by environment variables."""

    name: str
    auth_header_env: Optional[str] = None
    cookie_env: Optional[str] = None
    unauthenticated: bool = False
    description: str = ""

    @classmethod
    def from_policy_entry(cls, name: str, raw: Dict[str, Any]) -> "AuthProfile":
        return cls(
            name=name,
            auth_header_env=raw.get("auth_header_env"),
            cookie_env=raw.get("cookie_env"),
            unauthenticated=bool(raw.get("unauthenticated", False)),
            description=str(raw.get("description", "")),
        )

    def resolve_headers(self) -> Tuple[Dict[str, str], bool]:
        """
        Return (headers, is_configured).
        For authenticated profiles, returns is_configured=False if none of the
        configured env vars are set so callers don't run a bogus unauth diff.
        """
        if self.unauthenticated:
            return {}, True

        headers: Dict[str, str] = {}
        if self.auth_header_env:
            val = os.environ.get(self.auth_header_env, "").strip()
            if val:
                headers["Authorization"] = val
        if self.cookie_env:
            val = os.environ.get(self.cookie_env, "").strip()
            if val:
                headers["Cookie"] = val

        return headers, bool(headers)


def _strip_volatile_json(data: Any) -> Any:
    if isinstance(data, dict):
        return {
            k: _strip_volatile_json(v)
            for k, v in sorted(data.items(), key=lambda kv: str(kv[0]))
            if str(k).lower() not in VOLATILE_JSON_KEYS
        }
    if isinstance(data, list):
        return [_strip_volatile_json(item) for item in data]
    return data


def _collect_json_keys(data: Any, prefix: str = "") -> Set[str]:
    keys: Set[str] = set()
    if isinstance(data, dict):
        for k, v in data.items():
            key_str = str(k)
            if key_str.lower() in VOLATILE_JSON_KEYS:
                continue
            path = f"{prefix}.{key_str}" if prefix else key_str
            keys.add(path)
            keys.update(_collect_json_keys(v, path))
    elif isinstance(data, list) and data:
        keys.update(_collect_json_keys(data[0], f"{prefix}[]"))
    return keys


def _normalize_body(content_type: str, body: str) -> Tuple[str, Optional[Set[str]], bool]:
    """Return (normalized_text, json_keys_if_json, is_json)."""
    ct = (content_type or "").lower()
    stripped = (body or "").strip()
    if not stripped:
        return "", None, False

    if "json" in ct or stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
            cleaned = _strip_volatile_json(parsed)
            normalized = json.dumps(cleaned, sort_keys=True, separators=(",", ":"))
            return normalized, _collect_json_keys(cleaned), True
        except (ValueError, TypeError):
            pass

    cleaned_text = NONCE_OR_TOKEN_PATTERN.sub(r"\1[REDACTED]\2", stripped)
    cleaned_text = re.sub(r"\s+", " ", cleaned_text)
    return cleaned_text, None, False


def _similarity(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    # Bound comparison cost for very large pages while preserving accuracy.
    return difflib.SequenceMatcher(None, a[:20000], b[:20000]).ratio()


def _is_privileged_path(url: str) -> bool:
    path_lower = (urlparse(url).path or "/").lower()
    return any(
        re.search(rf"{re.escape(kw)}(?:/|$)", path_lower)
        for kw in PRIVILEGED_PATH_KEYWORDS
    )


def load_test_ids(path: str | Path) -> Dict[str, Dict[str, str]]:
    """
    Load explicit user-owned test object IDs for parameterized GET templates.
    Expected JSON format:
      { "id": { "owner": "101", "viewer": "202" } }
    """
    with Path(path).open("r", encoding="utf-8") as handle:
        raw = json.load(handle)
    if not isinstance(raw, dict):
        raise ValueError("test-ids file must contain a JSON object.")
    cleaned: Dict[str, Dict[str, str]] = {}
    for var_name, role_map in raw.items():
        if isinstance(role_map, dict):
            cleaned[str(var_name)] = {str(k): str(v) for k, v in role_map.items()}
    return cleaned


def resolve_template_for_role(
    url_template: str,
    role_name: str,
    test_ids: Dict[str, Dict[str, str]],
) -> Optional[str]:
    """
    Substitute {var} placeholders strictly using explicitly configured test IDs
    belonging to `role_name`. Returns None if any placeholder lacks an ID.
    """
    matches = TEMPLATE_VAR_PATTERN.findall(url_template)
    if not matches:
        return url_template
    resolved = url_template
    for var in matches:
        role_map = test_ids.get(var)
        if not role_map or role_name not in role_map or not role_map[role_name]:
            return None
        resolved = resolved.replace("{" + var + "}", role_map[role_name])
    return resolved


def compare_responses(
    url: str,
    baseline_profile: AuthProfile,
    baseline_resp: Tuple[int, str, str],
    target_profile: AuthProfile,
    target_resp: Tuple[int, str, str],
    *,
    is_cross_account_object: bool = False,
    json_similarity_threshold: float = 0.85,
    html_similarity_threshold: float = 0.90,
    key_overlap_threshold: float = 0.75,
) -> Optional[Finding]:
    """
    Compare (status_code, content_type, body) from baseline vs target profile.
    Returns a Finding lead when target unexpectedly receives similar 2xx data.
    """
    b_status, b_ct, b_body = baseline_resp
    t_status, t_ct, t_body = target_resp

    # Only evaluate endpoints where the baseline account succeeded with content.
    if not (200 <= b_status < 300) or not (b_body or "").strip():
        return None

    # Proper authorization enforcement (401/403/404/redirect/5xx) -> no finding.
    if not (200 <= t_status < 300) or not (t_body or "").strip():
        return None

    b_norm, b_keys, b_is_json = _normalize_body(b_ct, b_body)
    t_norm, t_keys, t_is_json = _normalize_body(t_ct, t_body)

    if not b_norm or not t_norm:
        return None

    # Content-type mismatch (e.g., JSON API vs HTML login page) is not an access-control leak.
    if b_is_json != t_is_json:
        return None

    sim = _similarity(b_norm, t_norm)
    role_label = f"{baseline_profile.name} vs {target_profile.name}"
    is_priv_route = _is_privileged_path(url)

    http_ev = format_http_evidence(
        "GET",
        url,
        request_headers={"Authorization": "[REDACTED]" if not target_profile.unauthenticated else "<none>"},
        status_code=t_status,
        response_headers={"Content-Type": t_ct} if t_ct else {},
        body_snippet=t_body[:160],
    )

    if b_is_json and t_is_json:
        key_overlap = 0.0
        if b_keys and t_keys:
            key_overlap = len(b_keys & t_keys) / max(1, len(b_keys))

        if sim >= json_similarity_threshold:
            if is_cross_account_object:
                title = f"Potential Unauthorized Data Access / IDOR ({role_label})"
                severity = "High"
                cwe = "CWE-639"
                desc = (
                    f"The '{target_profile.name}' profile read '{baseline_profile.name}'s explicitly "
                    f"configured test object URL and received a nearly identical 2xx JSON response."
                )
            elif is_priv_route:
                title = f"Potential Privilege Escalation ({role_label})"
                severity = "High"
                cwe = "CWE-863"
                desc = (
                    f"The '{target_profile.name}' profile accessed privileged-looking route '{url}' "
                    f"and received a nearly identical 2xx JSON response to '{baseline_profile.name}'."
                )
            else:
                title = f"Potential Broken Access Control ({role_label})"
                severity = "High" if target_profile.unauthenticated else "Medium"
                cwe = "CWE-639"
                desc = (
                    f"The '{target_profile.name}' profile received a nearly identical JSON response "
                    f"to '{baseline_profile.name}'. Verify whether this endpoint contains non-public or "
                    f"account-scoped data that should be restricted."
                )

            return Finding(
                type=title,
                check_id="access_control_diff",
                severity=severity,
                confidence="High" if (is_cross_account_object or is_priv_route) else "Medium",
                cwe=cwe,
                owasp="A01:2021 Broken Access Control",
                url=url,
                method="GET",
                parameter=[baseline_profile.name, target_profile.name],
                evidence=(
                    f"Both profiles received HTTP {b_status}/{t_status} JSON with "
                    f"similarity={sim:.2f}, key_overlap={key_overlap:.2f}, "
                    f"sizes={len(b_body)}B/{len(t_body)}B."
                ),
                http_evidence=http_ev,
                description=desc,
                remediation=(
                    "Enforce server-side authentication and object/role authorization checks on every "
                    "endpoint before returning non-public data."
                ),
                needs_manual_review=True,
            )

        if b_keys and len(b_keys) >= 2 and key_overlap >= key_overlap_threshold:
            return Finding(
                type=f"Shared JSON Schema Accessible Across Roles ({role_label})",
                check_id="access_control_diff",
                severity="Low",
                confidence="Low",
                cwe="CWE-862",
                owasp="A01:2021 Broken Access Control",
                url=url,
                method="GET",
                parameter=[baseline_profile.name, target_profile.name],
                evidence=(
                    f"Both profiles received HTTP {b_status}/{t_status} JSON with "
                    f"key_overlap={key_overlap:.2f} (similarity={sim:.2f})."
                ),
                http_evidence=http_ev,
                description=(
                    f"The '{target_profile.name}' profile received the same JSON structure as "
                    f"'{baseline_profile.name}' with different values. Confirm whether the fields are "
                    f"properly scoped to the requesting account."
                ),
                remediation="Review response serialization and field-level authorization rules per role.",
                needs_manual_review=True,
            )
        return None

    # Non-JSON (HTML/text): report conservatively since public pages match across roles.
    if sim >= html_similarity_threshold:
        return Finding(
            type=f"Identical Non-JSON Response Across Roles ({role_label})",
            check_id="access_control_diff",
            severity="Info",
            confidence="Low",
            cwe="CWE-862",
            owasp="A01:2021 Broken Access Control",
            url=url,
            method="GET",
            parameter=[baseline_profile.name, target_profile.name],
            evidence=(
                f"Both profiles received HTTP {b_status}/{t_status} ({t_ct or 'unknown'}) with "
                f"similarity={sim:.2f}, sizes={len(b_body)}B/{len(t_body)}B."
            ),
            http_evidence=http_ev,
            description=(
                "Expected for public marketing/login pages. Only investigate if this URL is supposed "
                "to expose private or role-restricted content."
            ),
            remediation="Ensure protected HTML routes verify authorization server-side.",
            needs_manual_review=True,
        )

    return None


def load_profiles(policy: ProgramPolicy) -> Dict[str, AuthProfile]:
    profiles: Dict[str, AuthProfile] = {}
    for name, raw in policy.auth_profiles.items():
        if isinstance(raw, dict):
            profiles[name] = AuthProfile.from_policy_entry(name, raw)
    return profiles


def load_endpoints_file(path: str | Path) -> List[str]:
    urls: List[str] = []
    with Path(path).open("r", encoding="utf-8") as handle:
        for line in handle:
            item = line.strip()
            if item and not item.startswith("#"):
                urls.append(item)
    return list(dict.fromkeys(urls))


def load_requests_spec(path: str | Path) -> List[Dict[str, Any]]:
    """
    Load structured JSON API request definitions for method-gated cross-role diffing.
    Example JSON array:
      [
        { "url": "https://staging.example.com/api/search", "method": "POST", "json": { "q": "demo" } }
      ]
    Each request is still strictly checked against policy.allowed_methods & scope.
    """
    with Path(path).open("r", encoding="utf-8") as handle:
        raw = json.load(handle)
    if not isinstance(raw, list):
        raise ValueError("requests-spec file must contain a JSON array of request objects.")
    specs: List[Dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict) or not item.get("url"):
            continue
        specs.append(
            {
                "url": str(item["url"]),
                "method": str(item.get("method", "GET")).upper(),
                "json": item.get("json"),
                "headers": dict(item.get("headers", {})) if isinstance(item.get("headers"), dict) else {},
            }
        )
    return specs


class AccessControlDiffer:
    """Policy-enforced read-only multi-role response comparator."""

    def __init__(
        self,
        policy: ProgramPolicy,
        *,
        rate_limiter: Optional[RateLimiter] = None,
        audit_logger: Optional[AuditLogger] = None,
    ):
        self.policy = policy
        self.rate_limiter = rate_limiter or RateLimiter(policy.rate_limit_rps)
        self.audit_logger = audit_logger
        self.blocked_events: List[str] = []
        self.skipped_profiles: List[str] = []

    def _fetch(
        self,
        url: str,
        extra_headers: Dict[str, str],
        *,
        method: str = "GET",
        json_body: Any = None,
        strip_policy_auth: bool = False,
    ) -> Optional[Tuple[int, str, str]]:
        method_up = method.upper().strip()
        if not self.policy.is_method_allowed(method_up):
            self.blocked_events.append(f"Blocked {method_up} for {url}: method not allowed by policy")
            return None
        active_policy = (
            replace(self.policy, auth_header_env=None, cookie_env=None)
            if strip_policy_auth
            else self.policy
        )
        # Use a fresh session per request so cookies from role A never leak to role B.
        with requests.Session() as session:
            try:
                kwargs: Dict[str, Any] = {}
                if json_body is not None:
                    kwargs["json"] = json_body
                resp = safe_request(
                    session,
                    method_up,
                    url,
                    active_policy,
                    self.rate_limiter,
                    audit_logger=self.audit_logger,
                    headers=extra_headers,
                    follow_redirects=False,
                    **kwargs,
                )
            except (requests.RequestException, ScopeViolationError) as exc:
                self.blocked_events.append(str(exc))
                return None
            return (resp.status_code, resp.headers.get("Content-Type", ""), resp.text)

    def run_request_specs(
        self,
        specs: Sequence[Dict[str, Any]],
        baseline_name: str,
        compare_names: Sequence[str],
        *,
        profiles: Optional[Dict[str, AuthProfile]] = None,
        test_ids: Optional[Dict[str, Dict[str, str]]] = None,
    ) -> List[Finding]:
        """Compare structured JSON API requests across roles (strictly policy-method gated)."""
        available = profiles if profiles is not None else load_profiles(self.policy)
        if baseline_name not in available:
            raise ValueError(f"Baseline profile '{baseline_name}' not found in policy auth_profiles.")

        baseline_profile = available[baseline_name]
        baseline_headers, baseline_ok = baseline_profile.resolve_headers()
        if not baseline_ok:
            msg = f"Baseline profile '{baseline_name}' has no credentials set in environment variables; skipping diff."
            self.skipped_profiles.append(msg)
            return []

        active_targets: List[Tuple[AuthProfile, Dict[str, str]]] = []
        for name in compare_names:
            if name == baseline_name or name not in available:
                continue
            prof = available[name]
            headers, ok = prof.resolve_headers()
            if not ok:
                self.skipped_profiles.append(f"Comparison profile '{name}' has no credentials set; skipping.")
                continue
            active_targets.append((prof, headers))
        if not active_targets:
            return []

        findings: List[Finding] = []
        for spec in specs:
            raw_url = str(spec.get("url", ""))
            method = str(spec.get("method", "GET")).upper()
            spec_headers = dict(spec.get("headers") or {})
            json_body = spec.get("json")

            has_template = bool(TEMPLATE_VAR_PATTERN.search(raw_url))
            if has_template:
                if not test_ids:
                    self.blocked_events.append(f"Skipped parameterized URL (no --test-ids provided): {raw_url}")
                    continue
                target_url = resolve_template_for_role(raw_url, baseline_name, test_ids)
                if not target_url:
                    self.blocked_events.append(f"Skipped {raw_url}: missing test ID for baseline '{baseline_name}'")
                    continue
            else:
                target_url = raw_url

            allowed, reason = self.policy.is_url_in_scope(target_url)
            if not allowed:
                self.blocked_events.append(f"Skipped {target_url}: {reason}")
                continue
            if not self.policy.is_method_allowed(method):
                self.blocked_events.append(f"Blocked {method} {target_url}: method not allowed by policy")
                continue

            b_headers = {**spec_headers, **baseline_headers}
            baseline_resp = self._fetch(
                target_url,
                b_headers,
                method=method,
                json_body=json_body,
                strip_policy_auth=baseline_profile.unauthenticated,
            )
            if baseline_resp is None:
                continue

            for target_profile, target_headers in active_targets:
                t_headers = spec_headers if target_profile.unauthenticated else {**spec_headers, **target_headers}
                target_resp = self._fetch(
                    target_url,
                    t_headers,
                    method=method,
                    json_body=json_body,
                    strip_policy_auth=target_profile.unauthenticated,
                )
                if target_resp is None:
                    continue
                finding = compare_responses(
                    target_url,
                    baseline_profile,
                    baseline_resp,
                    target_profile,
                    target_resp,
                    is_cross_account_object=has_template,
                )
                if finding:
                    finding.method = method
                    findings.append(finding)

        return deduplicate_findings(findings)

    def run(
        self,
        endpoints: Sequence[str],
        baseline_name: str,
        compare_names: Sequence[str],
        *,
        profiles: Optional[Dict[str, AuthProfile]] = None,
        test_ids: Optional[Dict[str, Dict[str, str]]] = None,
    ) -> List[Finding]:
        available = profiles if profiles is not None else load_profiles(self.policy)
        if baseline_name not in available:
            raise ValueError(f"Baseline profile '{baseline_name}' not found in policy auth_profiles.")

        baseline_profile = available[baseline_name]
        baseline_headers, baseline_ok = baseline_profile.resolve_headers()
        if not baseline_ok:
            msg = f"Baseline profile '{baseline_name}' has no credentials set in environment variables; skipping diff."
            self.skipped_profiles.append(msg)
            print(f"[!] {msg}")
            return []

        active_targets: List[Tuple[AuthProfile, Dict[str, str]]] = []
        for name in compare_names:
            if name == baseline_name or name not in available:
                continue
            prof = available[name]
            headers, ok = prof.resolve_headers()
            if not ok:
                msg = f"Comparison profile '{name}' has no credentials set in environment variables; skipping."
                self.skipped_profiles.append(msg)
                print(f"[!] {msg}")
                continue
            active_targets.append((prof, headers))

        if not active_targets:
            return []

        findings: List[Finding] = []
        for raw_url in dict.fromkeys(endpoints):
            has_template = bool(TEMPLATE_VAR_PATTERN.search(raw_url))
            if has_template:
                if not test_ids:
                    self.blocked_events.append(f"Skipped parameterized URL (no --test-ids provided): {raw_url}")
                    continue
                target_url = resolve_template_for_role(raw_url, baseline_name, test_ids)
                if not target_url:
                    self.blocked_events.append(f"Skipped {raw_url}: missing test ID for baseline '{baseline_name}'")
                    continue
            else:
                target_url = raw_url

            allowed, reason = self.policy.is_url_in_scope(target_url)
            if not allowed:
                self.blocked_events.append(f"Skipped {target_url}: {reason}")
                continue

            baseline_resp = self._fetch(
                target_url,
                baseline_headers,
                strip_policy_auth=baseline_profile.unauthenticated,
            )
            if baseline_resp is None:
                continue

            for target_profile, target_headers in active_targets:
                target_resp = self._fetch(
                    target_url,
                    {} if target_profile.unauthenticated else target_headers,
                    strip_policy_auth=target_profile.unauthenticated,
                )
                if target_resp is None:
                    continue

                finding = compare_responses(
                    target_url,
                    baseline_profile,
                    baseline_resp,
                    target_profile,
                    target_resp,
                    is_cross_account_object=has_template,
                )
                if finding:
                    findings.append(finding)

        return deduplicate_findings(findings)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Two-role access-control response differ (authorized test accounts only)."
    )
    parser.add_argument("--policy", required=True, help="Path to JSON program policy with auth_profiles")
    parser.add_argument("--endpoints", help="Text file with one in-scope URL per line")
    parser.add_argument("--requests-spec", help="Optional JSON array of {url, method, json, headers} specs (policy-method gated)")
    parser.add_argument("--test-ids", help="Optional JSON mapping template variables to user-owned test account IDs")
    parser.add_argument("--baseline", default="owner", help="High-privilege baseline profile name")
    parser.add_argument(
        "--compare",
        nargs="+",
        default=["viewer", "anon"],
        help="Comparison profile name(s) defined in policy auth_profiles",
    )
    parser.add_argument("--output", default="access_control_diff", help="Base report name (no extension)")
    parser.add_argument("--output-dir", default="reports", help="Directory for generated reports")
    args = parser.parse_args()

    if not args.endpoints and not args.requests_spec:
        raise SystemExit("Error: pass --endpoints and/or --requests-spec.")

    policy = ProgramPolicy.from_file(args.policy)
    test_ids = load_test_ids(args.test_ids) if args.test_ids else None
    differ = AccessControlDiffer(policy)
    findings: List[Finding] = []
    if args.endpoints:
        endpoints = load_endpoints_file(args.endpoints)
        findings.extend(
            differ.run(
                endpoints,
                baseline_name=args.baseline,
                compare_names=args.compare,
                test_ids=test_ids,
            )
        )
    if args.requests_spec:
        specs = load_requests_spec(args.requests_spec)
        findings.extend(
            differ.run_request_specs(
                specs,
                baseline_name=args.baseline,
                compare_names=args.compare,
                test_ids=test_ids,
            )
        )
    findings = deduplicate_findings(findings)

    print(
        f"[+] Access-control diff complete: {len(findings)} lead(s), "
        f"{len(differ.blocked_events)} blocked/skipped event(s)."
    )
    reporter = ReportGenerator(output_dir=args.output_dir)
    paths = reporter.generate(findings, args.output, policy_summary=policy.summary_dict())
    for fmt, path in paths.items():
        print(f"    - {fmt.upper():<4} -> {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
