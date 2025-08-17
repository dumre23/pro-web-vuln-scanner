# scanner_engine.py

import requests
from urllib.parse import urlparse, parse_qs, urljoin
from form_extractor import extract_forms_from_url
from vuln_plugins import load_plugins
from payloads import load_payloads
from crawler import WebCrawler
from reporter import ReportGenerator



class VulnerabilityScanner:
    def __init__(self, base_url, max_depth=2):
        self.base_url = base_url
        self.session = requests.Session()
        self.payloads_by_type = load_payloads()
        self.plugins = load_plugins(self.payloads_by_type)
        self.crawler = WebCrawler(base_url, max_depth=max_depth, session=self.session)
        self.vulnerabilities = []

    def scan(self):
        print(f"\n[★] Starting full scan on: {self.base_url}")
        discovered_urls = self.crawler.crawl()

        for url in discovered_urls:
            self._scan_url_params(url)
            self._scan_forms(url)

        self._report()

    def _scan_url_params(self, url):
        parsed = urlparse(url)
        if not parsed.query:
            return

        params = parse_qs(parsed.query)
        for plugin in self.plugins:
            for payload in plugin.payloads:
                injected_params = {k: payload for k in params}
                new_query = "&".join(f"{k}={v}" for k, v in injected_params.items())
                test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{new_query}"

                try:
                    resp = self.session.get(test_url, timeout=10)
                    if plugin.detect(resp, payload):
                        self.vulnerabilities.append({
                            "type": plugin.name,
                            "url": test_url,
                            "method": "GET",
                            "parameter": list(params.keys()),
                            "payload": payload
                        })
                        print(f"[!] {plugin.name} detected via GET → {test_url}")
                except requests.RequestException:
                    continue

    def _scan_forms(self, url):
        forms = extract_forms_from_url(url, session=self.session)
        for form in forms:
            for plugin in self.plugins:
                for payload in plugin.payloads:
                    data = {}
                    for input in form["inputs"]:
                        data[input["name"]] = payload

                    target_url = form["action"]
                    try:
                        if form["method"] == "post":
                            resp = self.session.post(target_url, data=data, timeout=10)
                        else:
                            resp = self.session.get(target_url, params=data, timeout=10)

                        if plugin.detect(resp, payload):
                            self.vulnerabilities.append({
                                "type": plugin.name,
                                "url": target_url,
                                "method": form["method"].upper(),
                                "parameter": list(data.keys()),
                                "payload": payload
                            })
                            print(f"[!] {plugin.name} detected via {form['method'].upper()} → {target_url}")
                    except requests.RequestException:
                        continue

    def _report(self):
        print("\n[✓] Scan complete. Summary:\n")
        if not self.vulnerabilities:
            print("  - No vulnerabilities detected.")
            return

        for vuln in self.vulnerabilities:
            print(f"  - [{vuln['type']}] at {vuln['url']}")
            print(f"      Method: {vuln['method']}")
            print(f"      Params: {vuln['parameter']}")
            print(f"      Payload: {vuln['payload']}\n")

        reporter = ReportGenerator()
        reporter.generate(self.vulnerabilities, self.base_url)

if __name__ == "__main__":
    target = input("Enter target URL: ").strip()
    if not target.startswith("http"):
        target = "http://" + target

    scanner = VulnerabilityScanner(target, max_depth=2)
    scanner.scan()
