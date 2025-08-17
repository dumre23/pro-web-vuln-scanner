# form_extractor.py

import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin
from typing import List, Dict, Optional


def get_forms(url: str, session: Optional[requests.Session] = None) -> List[BeautifulSoup]:
    """Fetch and return all forms found on a page."""
    try:
        if session:
            response = session.get(url, timeout=5)
        else:
            response = requests.get(url, timeout=5, headers={"User-Agent": "Mozilla/5.0"})
        response.raise_for_status()
        soup = BeautifulSoup(response.text, "lxml")
        return soup.find_all("form")
    except requests.RequestException as e:
        print(f"[-] Error fetching forms from {url}: {e}")
        return []


def parse_form(form: BeautifulSoup, base_url: str) -> Dict:
    """Extracts useful details from a form for testing."""
    form_details = {}

    action = form.attrs.get("action", "")
    method = form.attrs.get("method", "get").lower()
    form_details["action"] = urljoin(base_url, action)
    form_details["method"] = method

    inputs = []
    for input_tag in form.find_all(["input", "textarea", "select"]):
        input_type = input_tag.attrs.get("type", "text")
        input_name = input_tag.attrs.get("name")
        input_value = input_tag.attrs.get("value", "")
        if input_name:
            inputs.append({
                "type": input_type,
                "name": input_name,
                "value": input_value
            })

    form_details["inputs"] = inputs
    return form_details


def extract_forms_from_url(url: str, session: Optional[requests.Session] = None) -> List[Dict]:
    """Crawl a page and return all parsed forms."""
    print(f"[★] Extracting forms from: {url}")
    forms = get_forms(url, session=session)
    parsed_forms = []

    for form in forms:
        parsed = parse_form(form, url)
        parsed_forms.append(parsed)

    return parsed_forms


# Optional standalone usage
if __name__ == "__main__":
    test_url = input("Enter a URL to extract forms from: ").strip()
    if not test_url.startswith("http"):
        test_url = "http://" + test_url

    forms = extract_forms_from_url(test_url)
    for idx, form in enumerate(forms):
        print(f"\nForm #{idx + 1}")
        print(f"  Action: {form['action']}")
        print(f"  Method: {form['method'].upper()}")
        print(f"  Inputs:")
        for input_field in form["inputs"]:
            print(f"    - Name: {input_field['name']}, Type: {input_field['type']}, Default: '{input_field['value']}'")
