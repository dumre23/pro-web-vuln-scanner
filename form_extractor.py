# form_extractor.py
"""HTML form extraction helpers supporting single-pass parsing."""

from __future__ import annotations

import re
from typing import Dict, List, Optional
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup

CSRF_NAME_PATTERN = re.compile(
    r"(csrf|xsrf|authenticity_token|__requestverificationtoken|_token|anti[_-]?forgery)",
    re.IGNORECASE,
)


def parse_form(form: BeautifulSoup, base_url: str) -> Dict:
    """Extract structured details from a single BeautifulSoup <form> tag."""
    action = form.attrs.get("action", "")
    method = str(form.attrs.get("method", "get")).lower()
    enctype = str(form.attrs.get("enctype", "application/x-www-form-urlencoded")).lower()

    inputs: List[Dict[str, str]] = []
    has_csrf_field = False

    for tag in form.find_all(["input", "textarea", "select"]):
        input_name = tag.attrs.get("name")
        if not input_name:
            continue
        input_type = str(tag.attrs.get("type", tag.name)).lower()
        input_value = tag.attrs.get("value", "")
        if isinstance(input_value, list):
            input_value = " ".join(input_value)

        if tag.name == "select" and not input_value:
            selected = tag.find("option", selected=True) or tag.find("option")
            if selected:
                input_value = str(selected.attrs.get("value", selected.get_text(strip=True)))

        if CSRF_NAME_PATTERN.search(input_name):
            has_csrf_field = True

        inputs.append(
            {
                "type": input_type,
                "name": input_name,
                "value": str(input_value),
            }
        )

    return {
        "id": str(form.attrs.get("id", "")),
        "action": urljoin(base_url, action),
        "method": method,
        "enctype": enctype,
        "inputs": inputs,
        "has_csrf_field": has_csrf_field,
    }


def parse_forms_from_html(html: str, base_url: str) -> List[Dict]:
    """Parse all forms from an already-fetched HTML document (zero extra requests)."""
    if not html:
        return []
    soup = BeautifulSoup(html, "lxml")
    return [parse_form(form, base_url) for form in soup.find_all("form")]


def get_forms(url: str, session: Optional[requests.Session] = None) -> List[BeautifulSoup]:
    """Fetch a URL and return raw <form> tags (legacy standalone helper)."""
    try:
        client = session or requests
        response = client.get(url, timeout=5, headers={"User-Agent": "AuthorizedBugBountyAuditor/1.0"})
        response.raise_for_status()
        if "text/html" not in response.headers.get("Content-Type", "").lower():
            return []
        soup = BeautifulSoup(response.text, "lxml")
        return soup.find_all("form")
    except requests.RequestException as exc:
        print(f"[-] Error fetching forms from {url}: {exc}")
        return []


def extract_forms_from_url(url: str, session: Optional[requests.Session] = None) -> List[Dict]:
    """Fetch and parse all forms on a URL (legacy standalone helper)."""
    forms = get_forms(url, session=session)
    return [parse_form(form, url) for form in forms]
