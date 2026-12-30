# payloads/__init__.py
"""
Unified loader with safe-only filtering.

By default, load_payloads() excludes intrusive/destructive subcategories
(reverse shells, exfiltration, stacked writes, advanced chaining, WAF evasion)
and flattens dict-based modules so callers receive consistent list[str] values.
"""

from __future__ import annotations

from typing import Dict, List

from .xss import xss_payloads
from .sqli import sqli_payloads
from .cmdi import cmdi_payloads
from .ssti import ssti_payloads
from .xxe import xxe_payloads
from .crlf import crlf_payloads
from .redirect import redirect_payloads
from .traversal import traversal_payloads
from .ssrf import ssrf_payloads
from .upload import upload_payloads
from .sensitive import sensitive_file_paths
from .csrf import csrf_payloads
from .rce import rce_payloads
from .nosqli import nosqli_payloads
from .graphql import graphql_payloads
from .headerinj import header_injection_payloads

BLOCKED_UNSAFE_CATEGORIES = {
    "reverse_shells",
    "file_exfiltration",
    "oob_exfiltration",
    "dns_exfiltration",
    "stacked",
    "advanced_chaining",
    "waf_bypass",
    "time_blind",
    "blind_time",
}


def _flatten_dict_lists(data: dict, *, safe_only: bool = True) -> List[str]:
    """Flatten a dict of lists into a single de-duplicated list."""
    merged: List[str] = []
    for category, values in data.items():
        if safe_only and category in BLOCKED_UNSAFE_CATEGORIES:
            continue
        if isinstance(values, list):
            merged.extend(values)
    return list(dict.fromkeys(merged))


def load_payloads(*, safe_only: bool = True) -> Dict[str, List[str]]:
    """Return normalized category -> list[str] mapping (safe-only by default)."""
    return {
        "xss": _flatten_dict_lists(xss_payloads, safe_only=safe_only),
        "sqli": _flatten_dict_lists(sqli_payloads, safe_only=safe_only),
        "cmdi": _flatten_dict_lists(cmdi_payloads, safe_only=safe_only),
        "ssti": list(dict.fromkeys(ssti_payloads)),
        "xxe": list(dict.fromkeys(xxe_payloads)),
        "crlf": _flatten_dict_lists(crlf_payloads, safe_only=safe_only),
        "redirect": list(dict.fromkeys(redirect_payloads)),
        "traversal": _flatten_dict_lists(traversal_payloads, safe_only=safe_only),
        "ssrf": _flatten_dict_lists(ssrf_payloads, safe_only=safe_only),
        "upload": _flatten_dict_lists(upload_payloads, safe_only=safe_only),
        "files": list(dict.fromkeys(sensitive_file_paths)),
        "csrf": _flatten_dict_lists(csrf_payloads, safe_only=safe_only),
        "rce": list(dict.fromkeys(rce_payloads)),
        "nosqli": list(dict.fromkeys(nosqli_payloads)),
        "graphql": list(dict.fromkeys(graphql_payloads)),
        "header_injection": list(dict.fromkeys(header_injection_payloads)),
    }


def get_xss(category: str | None = None) -> List[str]:
    """Return XSS entries by category or all flattened safe entries."""
    if category and category in xss_payloads:
        if category in BLOCKED_UNSAFE_CATEGORIES:
            return []
        return list(dict.fromkeys(xss_payloads[category]))
    return _flatten_dict_lists(xss_payloads, safe_only=True)
