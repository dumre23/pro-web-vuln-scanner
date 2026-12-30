# vuln_plugins.py
"""
Policy-compliant, low-noise security checks for authorized web auditing.

All built-in checks are strictly passive or use harmless, non-destructive
canaries (no exploit payloads, data exfiltration, or destructive probes).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import shlex
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import requests

from crawler import PageSnapshot
from policy import AuditLogger, ProgramPolicy, RateLimiter, ScopeViolationError, safe_request

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
REDIRECT_PARAM_NAMES = {
    "next", "redirect", "redirect_uri", "redirect_url", "return", "return_to",
    "returnurl", "goto", "dest", "destination", "continue", "target", "url", "r",
}
CANARY_HOST = "scope-check.invalid"
CANARY_REDIRECT_URL = f"https://{CANARY_HOST}/redirect-check"

SENSITIVE_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
}

DEFAULT_CVSS_VECTORS: Dict[Tuple[str, str], str] = {
    ("cors_misconfig", "High"): "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
    ("cors_misconfig", "Medium"): "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
    ("oauth_audit", "High"): "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
    ("oauth_audit", "Medium"): "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
    ("access_control_diff", "High"): "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    ("access_control_diff", "Medium"): "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:M/I:N/A:N",
    ("jwt_hygiene", "Critical"): "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    ("jwt_hygiene", "High"): "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    ("open_redirect_canary", "Medium"): "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    ("graphql_introspection", "Medium"): "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    ("graphql_introspection", "Low"): "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    ("openapi_auth_audit", "Medium"): "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    ("exposed_metadata", "Low"): "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    ("csrf_form_audit", "Low"): "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
}

SAFE_JS_SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str], str], ...] = (
    ("AWS Access Key Pattern", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "High"),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Critical"),
    (
        "Hardcoded Password Literal",
        re.compile(r"""["']?password["']?\s*[:=]\s*["']([^"'\s]{6,})["']""", re.IGNORECASE),
        "Medium",
    ),
    (
        "Hardcoded Secret/Token Literal",
        re.compile(r"""["']?(?:client_secret|api[_-]?secret|auth[_-]?token)["']?\s*[:=]\s*["']([^"'\s]{12,})["']""", re.IGNORECASE),
        "Medium",
    ),
)

DOM_SINK_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("innerHTML assignment", re.compile(r"\.innerHTML\s*=", re.IGNORECASE)),
    ("document.write call", re.compile(r"\bdocument\.write\s*\(", re.IGNORECASE)),
    ("eval call", re.compile(r"\beval\s*\(", re.IGNORECASE)),
    ("Function constructor", re.compile(r"\bnew\s+Function\s*\(", re.IGNORECASE)),
)

SOURCE_MAP_COMMENT = re.compile(r"//#\s*sourceMappingURL=([^\s]+)", re.IGNORECASE)
INTERNAL_IP_PATTERN = re.compile(
    r"\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b"
)
SERVER_VERSION_PATTERN = re.compile(r"/\d+\.\d+")

GRAPHQL_INTROSPECTION_QUERY = "{ __schema { queryType { name } mutationType { name } types { name kind } } }"


def estimate_cvss_vector(check_id: str, severity: str) -> str:
    """Return an indicative CVSS 3.1 baseline vector (adjust for real target impact)."""
    return DEFAULT_CVSS_VECTORS.get((check_id, severity), "")


def format_curl_repro(
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    json_body: Optional[Dict[str, object]] = None,
) -> str:
    """Build a copy-pasteable curl command with sensitive headers redacted."""
    parts = ["curl", "-i", "-sS", "-X", method.upper()]
    for name, value in (headers or {}).items():
        safe_val = "<REDACTED>" if name.lower() in SENSITIVE_HEADER_NAMES else str(value)
        parts.extend(["-H", f"{name}: {safe_val}"])
    if json_body is not None:
        parts.extend(["-H", "Content-Type: application/json"])
        parts.extend(["--data-raw", json.dumps(json_body, separators=(",", ":"))])
    parts.append(url)
    return " ".join(shlex.quote(p) for p in parts)


def format_http_evidence(
    method: str,
    url: str,
    *,
    request_headers: Optional[Dict[str, str]] = None,
    status_code: Optional[int] = None,
    response_headers: Optional[Dict[str, str]] = None,
    body_snippet: str = "",
    max_body_chars: int = 240,
) -> str:
    """Format a compact, triage-ready HTTP excerpt with sensitive headers redacted."""
    parsed = urlparse(url)
    target_path = parsed.path or "/"
    if parsed.query:
        target_path += f"?{parsed.query}"
    host = parsed.netloc

    lines: List[str] = [f"{method.upper()} {target_path} HTTP/1.1"]
    if host:
        lines.append(f"Host: {host}")

    for name, value in (request_headers or {}).items():
        redacted = "[REDACTED]" if name.lower() in SENSITIVE_HEADER_NAMES else str(value)
        lines.append(f"{name}: {redacted}")

    if status_code is not None:
        lines.append("")
        lines.append(f"HTTP/1.1 {status_code}")
        for name, value in (response_headers or {}).items():
            redacted = "[REDACTED]" if name.lower() in SENSITIVE_HEADER_NAMES else str(value)
            lines.append(f"{name}: {redacted}")
        if body_snippet:
            clean = body_snippet.strip()[:max_body_chars]
            lines.append("")
            lines.append(clean)

    return "\n".join(lines)


def _redact_secret(value: str) -> str:
    value = value.strip()
    if len(value) <= 6:
        return "[REDACTED]"
    return f"{value[:3]}...{value[-2:]} (len={len(value)})"


def _ci_headers(headers: Dict[str, str]) -> Dict[str, str]:
    return {k.lower(): v for k, v in headers.items()}


def _make_id(check_id: str, url: str, method: str, params: Sequence[str], title: str) -> str:
    raw = f"{check_id}|{url}|{method.upper()}|{','.join(sorted(params))}|{title}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


@dataclass
class Finding:
    """Structured security finding ready for triage reporting."""

    type: str
    check_id: str
    severity: str
    confidence: str
    cwe: str
    owasp: str
    url: str
    method: str
    parameter: List[str] = field(default_factory=list)
    evidence: str = ""
    http_evidence: str = ""
    curl_repro: str = ""
    cvss_vector: str = ""
    description: str = ""
    remediation: str = ""
    needs_manual_review: bool = False
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    id: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            self.id = _make_id(self.check_id, self.url, self.method, self.parameter, self.type)
        if not self.cvss_vector:
            self.cvss_vector = estimate_cvss_vector(self.check_id, self.severity)
        if not self.curl_repro and self.method.upper() not in ("LOCAL", "") and self.url.startswith(("http://", "https://")):
            self.curl_repro = format_curl_repro(self.method, self.url)

    def to_dict(self) -> Dict[str, object]:
        return {
            "id": self.id,
            "type": self.type,
            "check_id": self.check_id,
            "severity": self.severity,
            "confidence": self.confidence,
            "cwe": self.cwe,
            "owasp": self.owasp,
            "cvss_vector": self.cvss_vector,
            "url": self.url,
            "method": self.method,
            "parameter": list(self.parameter),
            "evidence": self.evidence,
            "http_evidence": self.http_evidence,
            "curl_repro": self.curl_repro,
            "description": self.description,
            "remediation": self.remediation,
            "needs_manual_review": self.needs_manual_review,
            "timestamp": self.timestamp,
        }


def deduplicate_findings(findings: Iterable[Finding]) -> List[Finding]:
    """Remove duplicate findings by deterministic ID and sort by severity."""
    seen: Dict[str, Finding] = {}
    for item in findings:
        if item.id not in seen:
            seen[item.id] = item
    return sorted(seen.values(), key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.type, f.url))


# ---------------------------------------------------------------------------
# Passive checks (run directly on PageSnapshot — zero extra HTTP traffic)
# ---------------------------------------------------------------------------

def check_security_headers(page: PageSnapshot) -> List[Finding]:
    """Audit HTTP security headers and server banner disclosure."""
    findings: List[Finding] = []
    headers = _ci_headers(page.headers)
    is_https = urlparse(page.url).scheme.lower() == "https"
    csp = headers.get("content-security-policy", "")

    if is_https and "strict-transport-security" not in headers:
        findings.append(
            Finding(
                type="Missing HSTS Header",
                check_id="security_headers",
                severity="Low",
                confidence="Confirmed",
                cwe="CWE-319",
                owasp="A05:2021 Security Misconfiguration",
                url=page.url,
                method="GET",
                parameter=["Strict-Transport-Security"],
                evidence="Response over HTTPS omitted Strict-Transport-Security.",
                description="Without HSTS, browsers may allow initial plaintext HTTP connections or protocol downgrade attempts.",
                remediation="Send Strict-Transport-Security with an appropriate max-age (e.g., max-age=31536000; includeSubDomains).",
            )
        )

    if not csp:
        findings.append(
            Finding(
                type="Missing Content-Security-Policy Header",
                check_id="security_headers",
                severity="Low",
                confidence="Confirmed",
                cwe="CWE-693",
                owasp="A05:2021 Security Misconfiguration",
                url=page.url,
                method="GET",
                parameter=["Content-Security-Policy"],
                evidence="Content-Security-Policy header not present.",
                description="CSP provides defense-in-depth against client-side script injection and framing.",
                remediation="Deploy a strict Content-Security-Policy tailored to the application's trusted origins.",
            )
        )
    else:
        for risky in ("unsafe-inline", "unsafe-eval"):
            if risky in csp.lower():
                findings.append(
                    Finding(
                        type=f"Permissive CSP Directive ({risky})",
                        check_id="security_headers",
                        severity="Low",
                        confidence="High",
                        cwe="CWE-693",
                        owasp="A05:2021 Security Misconfiguration",
                        url=page.url,
                        method="GET",
                        parameter=["Content-Security-Policy"],
                        evidence=f"CSP contains '{risky}': {csp[:200]}",
                        description=f"Including '{risky}' weakens CSP protection against script injection.",
                        remediation="Replace unsafe directives with nonces or hashes where feasible.",
                        needs_manual_review=True,
                    )
                )

    if headers.get("x-content-type-options", "").lower() != "nosniff":
        findings.append(
            Finding(
                type="Missing X-Content-Type-Options: nosniff",
                check_id="security_headers",
                severity="Info",
                confidence="Confirmed",
                cwe="CWE-16",
                owasp="A05:2021 Security Misconfiguration",
                url=page.url,
                method="GET",
                parameter=["X-Content-Type-Options"],
                evidence=f"Observed header value: '{headers.get('x-content-type-options', '<missing>')}'",
                description="Missing nosniff allows browsers to MIME-sniff responses in older or misconfigured contexts.",
                remediation="Set X-Content-Type-Options: nosniff on HTTP responses.",
            )
        )

    has_frame_ancestors = "frame-ancestors" in csp.lower()
    if not headers.get("x-frame-options") and not has_frame_ancestors:
        findings.append(
            Finding(
                type="Missing Clickjacking Protection",
                check_id="security_headers",
                severity="Low",
                confidence="Confirmed",
                cwe="CWE-1021",
                owasp="A05:2021 Security Misconfiguration",
                url=page.url,
                method="GET",
                parameter=["X-Frame-Options", "Content-Security-Policy"],
                evidence="Neither X-Frame-Options nor CSP frame-ancestors is set.",
                description="Pages without framing restrictions may be embedded inside untrusted sites for UI redressing.",
                remediation="Set CSP frame-ancestors 'none' (or approved origins) and/or X-Frame-Options: DENY.",
            )
        )

    if "referrer-policy" not in headers:
        findings.append(
            Finding(
                type="Missing Referrer-Policy Header",
                check_id="security_headers",
                severity="Info",
                confidence="Confirmed",
                cwe="CWE-200",
                owasp="A05:2021 Security Misconfiguration",
                url=page.url,
                method="GET",
                parameter=["Referrer-Policy"],
                evidence="Referrer-Policy header not present.",
                description="Sensitive URL path or query parameters may leak in Referer headers to third-party origins.",
                remediation="Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
            )
        )

    server = headers.get("server", "")
    if server and SERVER_VERSION_PATTERN.search(server):
        findings.append(
            Finding(
                type="Server Version Disclosure",
                check_id="security_headers",
                severity="Info",
                confidence="Confirmed",
                cwe="CWE-200",
                owasp="A05:2021 Security Misconfiguration",
                url=page.url,
                method="GET",
                parameter=["Server"],
                evidence=f"Server: {server}",
                description="Server header exposes exact software version metadata.",
                remediation="Suppress version details from the Server response header.",
            )
        )

    powered_by = headers.get("x-powered-by", "")
    if powered_by:
        findings.append(
            Finding(
                type="Technology Disclosure (X-Powered-By)",
                check_id="security_headers",
                severity="Info",
                confidence="Confirmed",
                cwe="CWE-200",
                owasp="A05:2021 Security Misconfiguration",
                url=page.url,
                method="GET",
                parameter=["X-Powered-By"],
                evidence=f"X-Powered-By: {powered_by}",
                description="X-Powered-By discloses underlying framework/runtime information.",
                remediation="Remove the X-Powered-By header from HTTP responses.",
            )
        )

    return findings


def check_cookie_security(page: PageSnapshot) -> List[Finding]:
    """Audit Set-Cookie headers for missing Secure, HttpOnly, and SameSite flags."""
    findings: List[Finding] = []
    is_https = urlparse(page.url).scheme.lower() == "https"

    for raw_cookie in page.set_cookies:
        if not raw_cookie or "=" not in raw_cookie:
            continue
        cookie_name = raw_cookie.split("=", 1)[0].strip()
        lower = raw_cookie.lower()
        missing: List[str] = []

        if is_https and "; secure" not in lower and not lower.endswith("secure"):
            missing.append("Secure")
        if "; httponly" not in lower and not lower.endswith("httponly"):
            missing.append("HttpOnly")
        if "samesite=" not in lower:
            missing.append("SameSite")

        if missing:
            findings.append(
                Finding(
                    type=f"Cookie Missing Security Flags ({cookie_name})",
                    check_id="cookie_security",
                    severity="Low",
                    confidence="High",
                    cwe="CWE-614",
                    owasp="A05:2021 Security Misconfiguration",
                    url=page.url,
                    method="GET",
                    parameter=[cookie_name],
                    evidence=f"Cookie '{cookie_name}' omitted attribute(s): {', '.join(missing)}",
                    description="Cookies lacking protective flags increase exposure to interception, script access, or cross-site requests.",
                    remediation="Set Secure, HttpOnly (for session cookies), and SameSite=Lax or Strict as appropriate.",
                    needs_manual_review=True,
                )
            )

    return findings


def check_csrf_forms(page: PageSnapshot) -> List[Finding]:
    """Inspect each individual state-changing <form> for missing anti-CSRF fields."""
    findings: List[Finding] = []
    for form in page.forms:
        method = form.get("method", "get").upper()
        if method not in ("POST", "PUT", "PATCH", "DELETE"):
            continue
        if form.get("has_csrf_field"):
            continue

        findings.append(
            Finding(
                type="State-Changing Form Without Visible CSRF Token",
                check_id="csrf_form_audit",
                severity="Low",
                confidence="Medium",
                cwe="CWE-352",
                owasp="A01:2021 Broken Access Control",
                url=form.get("action", page.url),
                method=method,
                parameter=[inp["name"] for inp in form.get("inputs", []) if inp.get("name")],
                evidence=f"Form on {page.url} ({method} -> {form.get('action')}) has no recognized anti-CSRF input field.",
                description="State-changing forms without anti-CSRF tokens may be vulnerable to CSRF if SameSite cookies or custom headers are not enforced.",
                remediation="Verify server-side CSRF validation using per-session tokens and SameSite cookie attributes.",
                needs_manual_review=True,
            )
        )
    return findings


def analyze_js_content(js_url: str, content: str) -> Tuple[List[Finding], List[str]]:
    """
    Statically review JS text for risky patterns, internal IPs, and source maps.
    All secret-like matches are redacted before inclusion in findings.
    """
    findings: List[Finding] = []
    sourcemap_urls: List[str] = []

    if not content:
        return findings, sourcemap_urls

    for label, pattern, severity in SAFE_JS_SECRET_PATTERNS:
        matches = pattern.findall(content)
        if matches:
            sample = matches[0]
            if isinstance(sample, tuple):
                sample = sample[0]
            findings.append(
                Finding(
                    type=f"Potential Secret in Client-Side JS ({label})",
                    check_id="js_secret_hygiene",
                    severity=severity,
                    confidence="Low",
                    cwe="CWE-798",
                    owasp="A02:2021 Cryptographic Failures",
                    url=js_url,
                    method="GET",
                    parameter=["javascript_bundle"],
                    evidence=f"{len(matches)} match(es); redacted sample: {_redact_secret(str(sample))}",
                    description="Client-side JavaScript is publicly accessible. Hardcoded credentials or private keys require manual verification and rotation if real.",
                    remediation="Move secrets server-side, rotate any exposed credentials, and enforce strict API restrictions.",
                    needs_manual_review=True,
                )
            )

    internal_ips = sorted(set(INTERNAL_IP_PATTERN.findall(content)))
    if internal_ips:
        findings.append(
            Finding(
                type="Internal IP Literal Referenced in JS",
                check_id="js_secret_hygiene",
                severity="Info",
                confidence="Low",
                cwe="CWE-200",
                owasp="A05:2021 Security Misconfiguration",
                url=js_url,
                method="GET",
                parameter=["javascript_bundle"],
                evidence=f"Sample internal IP(s): {', '.join(internal_ips[:5])}",
                description="Private network addresses embedded in public bundles can reveal internal architecture metadata.",
                remediation="Remove unused internal endpoints/IP references from production builds.",
                needs_manual_review=True,
            )
        )

    for sink_name, pattern in DOM_SINK_PATTERNS:
        count = len(pattern.findall(content))
        if count:
            findings.append(
                Finding(
                    type=f"Client-Side DOM Sink Present ({sink_name})",
                    check_id="dom_sink_review",
                    severity="Info",
                    confidence="Low",
                    cwe="CWE-79",
                    owasp="A03:2021 Injection",
                    url=js_url,
                    method="GET",
                    parameter=["javascript_bundle"],
                    evidence=f"{count} occurrence(s) of '{sink_name}' (requires manual data-flow review).",
                    description="Presence of a DOM sink alone is not a vulnerability; verify manually whether untrusted input reaches it unsanitized.",
                    remediation="Prefer safe DOM APIs (e.g., textContent) and sanitize dynamic HTML with a vetted library.",
                    needs_manual_review=True,
                )
            )

    for map_ref in SOURCE_MAP_COMMENT.findall(content):
        map_ref = map_ref.strip()
        if map_ref and not map_ref.startswith("data:"):
            sourcemap_urls.append(urljoin(js_url, map_ref))

    return findings, sourcemap_urls


def check_inline_scripts(page: PageSnapshot) -> List[Finding]:
    findings: List[Finding] = []
    if not page.inline_scripts:
        return findings
    combined = "\n".join(page.inline_scripts)
    js_findings, _ = analyze_js_content(page.url, combined)
    return js_findings


# ---------------------------------------------------------------------------
# Safe active checks (read-only or inert canary; gated by policy.scan_mode)
# ---------------------------------------------------------------------------

def check_cors_misconfig(
    session: requests.Session,
    url: str,
    policy: ProgramPolicy,
    rate_limiter: Optional[RateLimiter] = None,
    *,
    audit_logger: Optional[AuditLogger] = None,
) -> List[Finding]:
    """
    Test CORS behavior with synthetic untrusted Origin, 'null' Origin, and
    optional OPTIONS preflight (when allowed by policy).
    """
    findings: List[Finding] = []
    probes: List[Tuple[str, str, Dict[str, str]]] = [
        ("GET", f"https://{CANARY_HOST}", {"Origin": f"https://{CANARY_HOST}"}),
        ("GET", "null", {"Origin": "null"}),
    ]
    if policy.is_method_allowed("OPTIONS"):
        probes.append(
            (
                "OPTIONS",
                f"https://{CANARY_HOST}",
                {
                    "Origin": f"https://{CANARY_HOST}",
                    "Access-Control-Request-Method": "GET",
                },
            )
        )

    for method, test_origin, req_headers in probes:
        try:
            resp = safe_request(
                session,
                method,
                url,
                policy,
                rate_limiter,
                audit_logger=audit_logger,
                headers=req_headers,
                follow_redirects=False,
            )
        except (requests.RequestException, ScopeViolationError):
            continue

        headers = _ci_headers(dict(resp.headers))
        acao = headers.get("access-control-allow-origin", "").strip()
        acac = headers.get("access-control-allow-credentials", "").strip().lower()

        if acao == test_origin:
            is_high = acac == "true"
            label = "Null Origin Accepted" if test_origin == "null" else "Arbitrary Origin Reflection"
            if method == "OPTIONS":
                label += " (Preflight)"
            if is_high:
                label += " with Credentials"

            http_ev = format_http_evidence(
                method,
                url,
                request_headers=req_headers,
                status_code=resp.status_code,
                response_headers={
                    k: v
                    for k, v in dict(resp.headers).items()
                    if k.lower() in (
                        "access-control-allow-origin",
                        "access-control-allow-credentials",
                        "access-control-allow-methods",
                        "access-control-allow-headers",
                        "vary",
                        "content-type",
                    )
                },
            )
            findings.append(
                Finding(
                    type=f"CORS {label}",
                    check_id="cors_misconfig",
                    severity="High" if is_high else "Medium",
                    confidence="High",
                    cwe="CWE-942",
                    owasp="A05:2021 Security Misconfiguration",
                    url=url,
                    method=method,
                    parameter=["Origin"],
                    evidence=f"{method} ACAO='{acao}', ACAC='{acac or '<absent>'}' for Origin '{test_origin}'.",
                    http_evidence=http_ev,
                    curl_repro=format_curl_repro(method, url, headers=req_headers),
                    description=(
                        "Server allowed an untrusted Origin value in Access-Control-Allow-Origin"
                        + (" together with Access-Control-Allow-Credentials: true, risking cross-origin data exposure." if is_high else ".")
                    ),
                    remediation="Validate Origin against an exact allowlist, reject 'null', and avoid combining broad origins with Allow-Credentials: true.",
                    needs_manual_review=True,
                )
            )
            if method == "GET" and test_origin == f"https://{CANARY_HOST}" and is_high:
                break
        elif method == "GET" and test_origin == f"https://{CANARY_HOST}" and acao == "*":
            findings.append(
                Finding(
                    type="Permissive Wildcard CORS Policy",
                    check_id="cors_misconfig",
                    severity="Info",
                    confidence="Confirmed",
                    cwe="CWE-942",
                    owasp="A05:2021 Security Misconfiguration",
                    url=url,
                    method="GET",
                    parameter=["Access-Control-Allow-Origin"],
                    evidence=f"ACAO='*', ACAC='{acac or '<absent>'}'.",
                    description="Wildcard CORS allows any website to read responses from this endpoint (expected only for intentionally public non-sensitive APIs).",
                    remediation="Restrict Access-Control-Allow-Origin to explicit trusted origins if responses contain sensitive data.",
                    needs_manual_review=True,
                )
            )

    return findings


def check_oauth_flow(
    session: requests.Session,
    url: str,
    policy: ProgramPolicy,
    rate_limiter: Optional[RateLimiter] = None,
    *,
    audit_logger: Optional[AuditLogger] = None,
) -> List[Finding]:
    """
    Safely audit OAuth/OIDC authorization URLs for:
      1. Missing `state` parameter (CSRF / account-linking risk indicator).
      2. `redirect_uri` accepting an inert external canary host (open redirect in OAuth).
    """
    findings: List[Finding] = []
    parsed = urlparse(url)
    path_lower = (parsed.path or "").lower()
    if not parsed.query:
        return findings

    params = parse_qsl(parsed.query, keep_blank_values=True)
    param_names_lower = {k.lower() for k, _v in params}
    looks_like_oauth = (
        ("redirect_uri" in param_names_lower or "client_id" in param_names_lower)
        and any(tok in path_lower for tok in ("oauth", "authorize", "sso", "oidc", "auth"))
    )
    if not looks_like_oauth:
        return findings

    if "client_id" in param_names_lower and "state" not in param_names_lower:
        findings.append(
            Finding(
                type="OAuth Authorization URL Missing state Parameter (ATO/CSRF Risk)",
                check_id="oauth_audit",
                severity="Medium",
                confidence="Medium",
                cwe="CWE-352",
                owasp="A07:2021 Identification and Authentication Failures",
                url=url,
                method="GET",
                parameter=["state"],
                evidence=f"Observed OAuth query parameters without 'state': {sorted(param_names_lower)}",
                description="OAuth authorization requests without a cryptographically bound 'state' parameter may allow login CSRF or account-linking attacks.",
                remediation="Require a unique, session-bound 'state' parameter on every OAuth authorization request and verify it on callback.",
                needs_manual_review=True,
            )
        )

    for idx, (name, _val) in enumerate(params):
        if name.lower() != "redirect_uri":
            continue
        mutated = list(params)
        mutated[idx] = (name, CANARY_REDIRECT_URL)
        test_url = urlunparse(parsed._replace(query=urlencode(mutated, doseq=True)))
        try:
            resp = safe_request(
                session,
                "GET",
                test_url,
                policy,
                rate_limiter,
                audit_logger=audit_logger,
                follow_redirects=False,
            )
        except (requests.RequestException, ScopeViolationError):
            continue

        if resp.status_code not in (301, 302, 303, 307, 308):
            continue
        location = resp.headers.get("Location", "")
        loc_host = (urlparse(location).hostname or "").lower()
        if loc_host == CANARY_HOST:
            http_ev = format_http_evidence(
                "GET",
                test_url,
                status_code=resp.status_code,
                response_headers={k: v for k, v in dict(resp.headers).items() if k.lower() in ("location", "content-type")},
            )
            findings.append(
                Finding(
                    type="OAuth redirect_uri Accepts Arbitrary Host (Open Redirect Chaining Risk)",
                    check_id="oauth_audit",
                    severity="High",
                    confidence="High",
                    cwe="CWE-601",
                    owasp="A07:2021 Identification and Authentication Failures",
                    url=url,
                    method="GET",
                    parameter=["redirect_uri"],
                    evidence=f"HTTP {resp.status_code} with Location: {location}",
                    http_evidence=http_ev,
                    curl_repro=format_curl_repro("GET", test_url),
                    description="An OAuth endpoint redirected to an untrusted external canary host specified in 'redirect_uri'. This pattern is frequently chained in authorization-code/token interception risks.",
                    remediation="Enforce exact-match allowlisting for registered redirect_uri values on the authorization server.",
                    needs_manual_review=True,
                )
            )

    return findings


def check_oidc_discovery(
    session: requests.Session,
    base_url: str,
    policy: ProgramPolicy,
    rate_limiter: Optional[RateLimiter] = None,
    *,
    audit_logger: Optional[AuditLogger] = None,
) -> List[Finding]:
    """Passively inspect /.well-known/openid-configuration for insecure endpoints."""
    findings: List[Finding] = []
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}/"
    disc_url = urljoin(origin, ".well-known/openid-configuration")
    allowed, _ = policy.is_url_in_scope(disc_url)
    if not allowed:
        return findings
    try:
        resp = safe_request(
            session,
            "GET",
            disc_url,
            policy,
            rate_limiter,
            audit_logger=audit_logger,
            follow_redirects=False,
        )
    except (requests.RequestException, ScopeViolationError):
        return findings
    if resp.status_code != 200:
        return findings
    try:
        doc = json.loads(resp.text)
    except (ValueError, TypeError):
        return findings
    if not isinstance(doc, dict) or "issuer" not in doc:
        return findings

    insecure_fields = [
        k for k in ("authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri")
        if isinstance(doc.get(k), str) and doc[k].lower().startswith("http://")
    ]
    if insecure_fields:
        findings.append(
            Finding(
                type="OIDC Discovery Exposes Plaintext HTTP Endpoints",
                check_id="oauth_audit",
                severity="High",
                confidence="Confirmed",
                cwe="CWE-319",
                owasp="A02:2021 Cryptographic Failures",
                url=disc_url,
                method="GET",
                parameter=insecure_fields,
                evidence=f"Insecure http:// URL(s) in OIDC metadata: {', '.join(insecure_fields)}",
                description="Authentication endpoints over plaintext HTTP expose credentials, authorization codes, and tokens to interception.",
                remediation="Serve all OAuth/OIDC endpoints exclusively over HTTPS.",
            )
        )

    grant_types = [str(g).lower() for g in doc.get("grant_types_supported", []) if isinstance(g, str)]
    if "implicit" in grant_types:
        findings.append(
            Finding(
                type="OIDC Discovery Supports Deprecated Implicit Grant",
                check_id="oauth_audit",
                severity="Low",
                confidence="Confirmed",
                cwe="CWE-347",
                owasp="A07:2021 Identification and Authentication Failures",
                url=disc_url,
                method="GET",
                parameter=["grant_types_supported"],
                evidence="grant_types_supported includes 'implicit'.",
                description="The legacy implicit flow exposes tokens in browser URL fragments and Referer logs.",
                remediation="Disable the implicit grant and use Authorization Code Flow with PKCE.",
                needs_manual_review=True,
            )
        )

    return findings


def _b64url_decode_json(segment: str) -> Optional[Dict[str, object]]:
    try:
        padding = "=" * (-len(segment) % 4)
        decoded = base64.urlsafe_b64decode(segment + padding)
        obj = json.loads(decoded.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except (ValueError, TypeError):
        return None


def check_jwt_hygiene(token: str, source_label: str = "policy_auth_header") -> List[Finding]:
    """
    Locally audit the researcher's OWN configured test-account JWT (read-only,
    zero network calls, zero token tampering). Raw token values are never logged.
    """
    findings: List[Finding] = []
    raw = token.strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    parts = raw.split(".")
    if len(parts) != 3:
        return findings

    header = _b64url_decode_json(parts[0])
    payload = _b64url_decode_json(parts[1])
    if not header or not payload:
        return findings

    alg = str(header.get("alg", "")).strip()
    if alg.lower() == "none":
        findings.append(
            Finding(
                type="JWT Uses Insecure 'none' Algorithm (ATO Risk)",
                check_id="jwt_hygiene",
                severity="Critical",
                confidence="Confirmed",
                cwe="CWE-347",
                owasp="A07:2021 Identification and Authentication Failures",
                url=f"token://{source_label}",
                method="LOCAL",
                parameter=["alg"],
                evidence="Observed JWT header alg='none' on configured test-account token.",
                description="Tokens signed with alg='none' lack cryptographic integrity verification and risk authentication bypass.",
                remediation="Reject alg='none' and strictly allowlist expected signing algorithms server-side.",
            )
        )

    if "exp" not in payload:
        findings.append(
            Finding(
                type="JWT Missing Expiration (exp) Claim",
                check_id="jwt_hygiene",
                severity="Medium",
                confidence="Confirmed",
                cwe="CWE-613",
                owasp="A07:2021 Identification and Authentication Failures",
                url=f"token://{source_label}",
                method="LOCAL",
                parameter=["exp"],
                evidence="Configured test-account JWT payload contains no 'exp' claim.",
                description="Tokens without expiration remain valid indefinitely if leaked or intercepted.",
                remediation="Set short-lived 'exp' claims on access tokens and use revocable refresh tokens.",
            )
        )
    elif isinstance(payload.get("exp"), (int, float)) and isinstance(payload.get("iat"), (int, float)):
        ttl_hours = (payload["exp"] - payload["iat"]) / 3600.0
        if ttl_hours > 24 * 7:
            findings.append(
                Finding(
                    type="JWT Has Long Lifetime (>7 days)",
                    check_id="jwt_hygiene",
                    severity="Low",
                    confidence="Confirmed",
                    cwe="CWE-613",
                    owasp="A07:2021 Identification and Authentication Failures",
                    url=f"token://{source_label}",
                    method="LOCAL",
                    parameter=["exp", "iat"],
                    evidence=f"Observed token TTL: ~{ttl_hours:.1f} hours ({ttl_hours / 24:.1f} days).",
                    description="Long-lived access tokens widen the window for misuse if exposed.",
                    remediation="Reduce access-token TTL (e.g., 15–60 minutes) and rotate refresh tokens.",
                )
            )

    sensitive_keys = [
        k for k in payload.keys()
        if any(s in str(k).lower() for s in ("password", "passwd", "secret", "ssn", "private_key", "credit_card"))
    ]
    if sensitive_keys:
        findings.append(
            Finding(
                type="Sensitive Claim Key Found in JWT Payload",
                check_id="jwt_hygiene",
                severity="High",
                confidence="High",
                cwe="CWE-200",
                owasp="A02:2021 Cryptographic Failures",
                url=f"token://{source_label}",
                method="LOCAL",
                parameter=sorted(str(k) for k in sensitive_keys),
                evidence=f"Sensitive claim name(s) present (values redacted): {', '.join(sorted(str(k) for k in sensitive_keys))}",
                description="JWT payloads are only base64url-encoded (not encrypted) and can be read by any holder.",
                remediation="Remove secrets and sensitive PII from JWT payloads.",
                needs_manual_review=True,
            )
        )

    return findings


def _get_soft_404_fingerprint(
    session: requests.Session,
    base_url: str,
    policy: ProgramPolicy,
    rate_limiter: Optional[RateLimiter],
    *,
    audit_logger: Optional[AuditLogger] = None,
) -> Optional[Tuple[int, int, str]]:
    """Fetch a random nonexistent path to detect SPA/soft-404 responses."""
    token = secrets.token_hex(8)
    probe_url = urljoin(base_url, f"/.nonexistent-check-{token}")
    try:
        resp = safe_request(
            session,
            "GET",
            probe_url,
            policy,
            rate_limiter,
            audit_logger=audit_logger,
            follow_redirects=False,
        )
        snippet = resp.text[:200]
        return (resp.status_code, len(resp.text), hashlib.sha256(snippet.encode("utf-8", "ignore")).hexdigest())
    except (requests.RequestException, ScopeViolationError):
        return None


def check_exposed_metadata(
    session: requests.Session,
    base_url: str,
    sourcemap_urls: Sequence[str],
    policy: ProgramPolicy,
    rate_limiter: Optional[RateLimiter] = None,
    *,
    audit_logger: Optional[AuditLogger] = None,
) -> List[Finding]:
    """Check for exposed JS source maps and API schema files with soft-404 filtering."""
    findings: List[Finding] = []
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}/"
    baseline = _get_soft_404_fingerprint(session, origin, policy, rate_limiter, audit_logger=audit_logger)

    candidates: List[Tuple[str, str, str]] = []
    for map_url in sorted(set(sourcemap_urls)):
        candidates.append((map_url, "sourcemap", "Exposed JavaScript Source Map"))
    for path in ("openapi.json", "swagger.json", "v1/openapi.json", "api/openapi.json"):
        candidates.append((urljoin(origin, path), "openapi", "Public API Specification Exposed"))

    for target_url, kind, title in candidates:
        allowed, _ = policy.is_url_in_scope(target_url)
        if not allowed:
            continue
        try:
            resp = safe_request(
                session,
                "GET",
                target_url,
                policy,
                rate_limiter,
                audit_logger=audit_logger,
                follow_redirects=False,
            )
        except (requests.RequestException, ScopeViolationError):
            continue

        if resp.status_code != 200:
            continue

        snippet_hash = hashlib.sha256(resp.text[:200].encode("utf-8", "ignore")).hexdigest()
        if baseline and resp.status_code == baseline[0] and (
            snippet_hash == baseline[2] or abs(len(resp.text) - baseline[1]) < 40
        ):
            continue

        ct = resp.headers.get("Content-Type", "").lower()
        body_lower = resp.text[:4000].lower()

        if kind == "sourcemap":
            if '"sources"' in body_lower and ('"mappings"' in body_lower or '"sourcescontent"' in body_lower):
                http_ev = format_http_evidence(
                    "GET",
                    target_url,
                    status_code=resp.status_code,
                    response_headers={k: v for k, v in dict(resp.headers).items() if k.lower() in ("content-type", "content-length")},
                    body_snippet=resp.text[:160],
                )
                findings.append(
                    Finding(
                        type=title,
                        check_id="exposed_metadata",
                        severity="Low",
                        confidence="Confirmed",
                        cwe="CWE-540",
                        owasp="A05:2021 Security Misconfiguration",
                        url=target_url,
                        method="GET",
                        parameter=[],
                        evidence=f"HTTP 200 ({len(resp.text)} bytes) with source map JSON structure.",
                        http_evidence=http_ev,
                        description="Public source maps reveal original unminified frontend source code and internal comments.",
                        remediation="Exclude .map files from public production deployments or restrict access to error-tracking systems.",
                    )
                )
        elif kind == "openapi":
            if "json" in ct and ('"openapi"' in body_lower or '"swagger"' in body_lower):
                http_ev = format_http_evidence(
                    "GET",
                    target_url,
                    status_code=resp.status_code,
                    response_headers={k: v for k, v in dict(resp.headers).items() if k.lower() in ("content-type", "content-length")},
                    body_snippet=resp.text[:160],
                )
                findings.append(
                    Finding(
                        type=title,
                        check_id="exposed_metadata",
                        severity="Info",
                        confidence="Confirmed",
                        cwe="CWE-200",
                        owasp="A05:2021 Security Misconfiguration",
                        url=target_url,
                        method="GET",
                        parameter=[],
                        evidence=f"HTTP 200 ({ct}, {len(resp.text)} bytes) contains OpenAPI/Swagger schema keys.",
                        http_evidence=http_ev,
                        description="API schema exposure aids endpoint discovery (verify whether documentation is intended to be public).",
                        remediation="Restrict internal API specifications to authenticated users or private networks.",
                        needs_manual_review=True,
                    )
                )

    return findings


def check_open_redirect_canary(
    session: requests.Session,
    url: str,
    policy: ProgramPolicy,
    rate_limiter: Optional[RateLimiter] = None,
    *,
    audit_logger: Optional[AuditLogger] = None,
) -> List[Finding]:
    """
    Test redirect-like query parameters using an inert canary URL and
    strict Location-header host verification (no redirects followed).
    """
    findings: List[Finding] = []
    parsed = urlparse(url)
    if not parsed.query:
        return findings

    params = parse_qsl(parsed.query, keep_blank_values=True)
    for idx, (name, _val) in enumerate(params):
        if name.lower() not in REDIRECT_PARAM_NAMES:
            continue

        mutated = list(params)
        mutated[idx] = (name, CANARY_REDIRECT_URL)
        test_url = urlunparse(parsed._replace(query=urlencode(mutated, doseq=True)))

        try:
            resp = safe_request(
                session,
                "GET",
                test_url,
                policy,
                rate_limiter,
                audit_logger=audit_logger,
                follow_redirects=False,
            )
        except (requests.RequestException, ScopeViolationError):
            continue

        if resp.status_code not in (301, 302, 303, 307, 308):
            continue

        location = resp.headers.get("Location", "")
        loc_host = (urlparse(location).hostname or "").lower()
        if loc_host == CANARY_HOST:
            http_ev = format_http_evidence(
                "GET",
                test_url,
                status_code=resp.status_code,
                response_headers={k: v for k, v in dict(resp.headers).items() if k.lower() in ("location", "content-type")},
            )
            findings.append(
                Finding(
                    type="Potential Open Redirect",
                    check_id="open_redirect_canary",
                    severity="Medium",
                    confidence="High",
                    cwe="CWE-601",
                    owasp="A01:2021 Broken Access Control",
                    url=url,
                    method="GET",
                    parameter=[name],
                    evidence=f"HTTP {resp.status_code} with Location: {location}",
                    http_evidence=http_ev,
                    curl_repro=format_curl_repro("GET", test_url),
                    description="Redirect parameter caused the server to emit a Location header pointing to an arbitrary external host.",
                    remediation="Validate redirect targets against an allowlist of relative paths or approved hosts.",
                )
            )

    return findings


def check_canary_reflection(
    session: requests.Session,
    url: str,
    policy: ProgramPolicy,
    rate_limiter: Optional[RateLimiter] = None,
    *,
    audit_logger: Optional[AuditLogger] = None,
) -> List[Finding]:
    """
    Send a harmless alphanumeric canary one GET parameter at a time to detect
    whether raw input is reflected inside an HTML response (manual review only).
    """
    findings: List[Finding] = []
    parsed = urlparse(url)
    if not parsed.query:
        return findings

    params = parse_qsl(parsed.query, keep_blank_values=True)
    for idx, (name, _val) in enumerate(params):
        canary = f"wbvprobe{secrets.token_hex(4)}"
        mutated = list(params)
        mutated[idx] = (name, canary)
        test_url = urlunparse(parsed._replace(query=urlencode(mutated, doseq=True)))

        try:
            resp = safe_request(
                session,
                "GET",
                test_url,
                policy,
                rate_limiter,
                audit_logger=audit_logger,
                follow_redirects=False,
            )
        except (requests.RequestException, ScopeViolationError):
            continue

        ct = resp.headers.get("Content-Type", "").lower()
        if "text/html" in ct and canary in resp.text:
            pos = resp.text.find(canary)
            snippet = resp.text[max(0, pos - 40): pos + len(canary) + 40]
            http_ev = format_http_evidence(
                "GET",
                test_url,
                status_code=resp.status_code,
                response_headers={"Content-Type": resp.headers.get("Content-Type", "")},
                body_snippet=snippet,
            )
            findings.append(
                Finding(
                    type="Input Reflected in HTML Response (Manual Review)",
                    check_id="canary_reflection",
                    severity="Info",
                    confidence="Medium",
                    cwe="CWE-79",
                    owasp="A03:2021 Injection",
                    url=url,
                    method="GET",
                    parameter=[name],
                    evidence=f"Inert alphanumeric canary '{canary}' appeared in HTML response body.",
                    http_evidence=http_ev,
                    curl_repro=format_curl_repro("GET", test_url),
                    description="This does NOT confirm XSS by itself. Manually verify whether the application properly context-encodes special characters in this sink.",
                    remediation="Apply context-appropriate output encoding (HTML, attribute, JS, URL) for all reflected inputs.",
                    needs_manual_review=True,
                )
            )

    return findings


def check_graphql_introspection(
    session: requests.Session,
    graphql_url: str,
    policy: ProgramPolicy,
    rate_limiter: Optional[RateLimiter] = None,
    *,
    audit_logger: Optional[AuditLogger] = None,
) -> List[Finding]:
    """
    Read-only GraphQL introspection check.
    Tries GET first (fits default read-only policy), and POST only when allowed.
    """
    allowed, _ = policy.is_url_in_scope(graphql_url)
    if not allowed:
        return []

    attempts: List[Tuple[str, str, Optional[Dict[str, object]]]] = [
        ("GET", f"{graphql_url}{'&' if '?' in graphql_url else '?'}{urlencode({'query': GRAPHQL_INTROSPECTION_QUERY})}", None),
    ]
    if policy.is_method_allowed("POST"):
        attempts.append(("POST", graphql_url, {"query": GRAPHQL_INTROSPECTION_QUERY}))

    for method, req_url, json_body in attempts:
        try:
            kwargs = {"json": json_body} if json_body is not None else {}
            resp = safe_request(
                session,
                method,
                req_url,
                policy,
                rate_limiter,
                audit_logger=audit_logger,
                follow_redirects=False,
                **kwargs,
            )
        except (requests.RequestException, ScopeViolationError):
            continue

        if resp.status_code != 200:
            continue
        try:
            doc = json.loads(resp.text)
        except (ValueError, TypeError):
            continue
        schema = (doc.get("data") or {}).get("__schema") if isinstance(doc, dict) else None
        if not isinstance(schema, dict):
            continue

        types = schema.get("types") or []
        custom_types = [
            str(t.get("name"))
            for t in types
            if isinstance(t, dict) and t.get("name") and not str(t.get("name")).startswith("__")
        ]
        has_mutations = isinstance(schema.get("mutationType"), dict) and bool(schema["mutationType"].get("name"))
        severity = "Medium" if has_mutations else "Low"
        http_ev = format_http_evidence(
            method,
            req_url,
            status_code=resp.status_code,
            response_headers={k: v for k, v in dict(resp.headers).items() if k.lower() == "content-type"},
            body_snippet=f"custom_types={len(custom_types)}, mutations_exposed={has_mutations}, sample={custom_types[:8]}",
        )
        return [
            Finding(
                type="GraphQL Introspection Enabled" + (" (Mutations Exposed)" if has_mutations else ""),
                check_id="graphql_introspection",
                severity=severity,
                confidence="Confirmed",
                cwe="CWE-200",
                owasp="A05:2021 Security Misconfiguration",
                url=graphql_url,
                method=method,
                parameter=["query"],
                evidence=(
                    f"Introspection returned {len(custom_types)} non-internal type(s); "
                    f"mutationType present={has_mutations}."
                ),
                http_evidence=http_ev,
                curl_repro=format_curl_repro(method, req_url, json_body=json_body),
                description=(
                    "GraphQL introspection reveals the API schema, queries, and mutations, aiding "
                    "mapping of privileged or sensitive operations."
                ),
                remediation="Disable introspection in production or restrict it to authenticated internal tooling.",
                needs_manual_review=True,
            )
        ]

    return []
