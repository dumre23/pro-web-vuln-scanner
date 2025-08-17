# scanner.py

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests

from crawler import WebCrawler
from form_extractor import extract_forms_from_url
from payloads import load_payloads
from vuln_plugins import load_plugins
from reporter import ReportGenerator

MAX_THREADS = 20  # Adjust based on your machine/network

def test_payload(session, url, form, plugin, payload):
    form_data = {inp["name"]: payload for inp in form["inputs"]}
    try:
        if form["method"] == "post":
            resp = session.post(form["action"], data=form_data, timeout=10)
        else:
            resp = session.get(form["action"], params=form_data, timeout=10)

        if plugin.detect(resp, payload):
            return {
                "type": plugin.name,
                "url": url,
                "method": form["method"],
                "parameter": [inp["name"] for inp in form["inputs"]],
                "payload": payload,
            }
    except requests.RequestException:
        pass
    return None

def scan_url_concurrent(url, depth):
    session = requests.Session()
    crawler = WebCrawler(base_url=url, max_depth=depth, session=session)
    urls = crawler.crawl()

    payloads_by_type = load_payloads()
    plugins = load_plugins(payloads_by_type)

    tasks = []
    results = []

    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        for target_url in urls:
            print(f"\n[🔍] Scanning: {target_url}")
            forms = extract_forms_from_url(target_url, session=session)
            for form in forms:
                for plugin in plugins:
                    for payload in plugin.payloads:
                        tasks.append(executor.submit(test_payload, session, target_url, form, plugin, payload))

        for future in as_completed(tasks):
            result = future.result()
            if result:
                print(f"  [!!] {result['type']} detected at {result['url']}")
                results.append(result)

    return results

def main():
    parser = argparse.ArgumentParser(description="⚡ Professional Web Vulnerability Scanner")
    parser.add_argument("--url", required=True, help="Target URL to scan")
    parser.add_argument("--depth", type=int, default=2, help="Max crawl depth")
    parser.add_argument("--output", default="scan_output", help="Base name for report files (no extension)")

    args = parser.parse_args()
    results = scan_url_concurrent(args.url, args.depth)

    reporter = ReportGenerator()
    reporter.generate(results, args.output)

if __name__ == "__main__":
    main()
