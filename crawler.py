# crawler.py

import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, urldefrag
import random
import time

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.5 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 16_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.5 Mobile/15E148 Safari/604.1",
]

ACCEPT_LANGUAGES = [
    "en-US,en;q=0.9",
    "en-GB,en;q=0.8",
    "en;q=0.7",
    "fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7",
    "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7",
]

REFERERS = [
    "https://www.google.com/",
    "https://www.bing.com/",
    "https://duckduckgo.com/",
    "https://search.yahoo.com/",
    "",
]


class WebCrawler:
    def __init__(
        self,
        base_url,
        max_depth=3,
        cookie=None,
        auth=None,
        user_agent=None,
        proxies=None,
        session=None,
        min_delay=1,
        max_delay=3,
        max_retries=3,
    ):
        self.base_url = self.normalize_url(base_url)
        self.base_domain = urlparse(self.base_url).netloc
        self.max_depth = max_depth
        self.visited = set()
        self.discovered_urls = []

        self.min_delay = min_delay
        self.max_delay = max_delay
        self.max_retries = max_retries

        self.session = session or requests.Session()
        if cookie:
            self.session.headers.update({"Cookie": cookie})
        self.session.headers.update({"User-Agent": user_agent or random.choice(USER_AGENTS)})
        if auth:
            self.session.auth = auth
        if proxies:
            self.session.proxies.update(proxies)

    def normalize_url(self, url):
        return urldefrag(url)[0].rstrip("/")

    def is_internal(self, url):
        parsed = urlparse(url)
        return parsed.netloc == "" or parsed.netloc == self.base_domain

    def is_valid(self, url):
        invalid_extensions = ('.jpg', '.jpeg', '.png', '.gif', '.svg',
                              '.css', '.js', '.ico', '.pdf', '.zip', '.exe',
                              '.woff', '.ttf', '.eot', '.otf', '.mp4', '.webm', '.avi')
        return not url.lower().endswith(invalid_extensions)

    def _set_random_headers(self):
        self.session.headers.update({
            "User-Agent": random.choice(USER_AGENTS),
            "Accept-Language": random.choice(ACCEPT_LANGUAGES),
            "Referer": random.choice(REFERERS),
        })

    def _request_with_retries(self, url):
        retries = 0
        while retries < self.max_retries:
            try:
                self._set_random_headers()
                response = self.session.get(url, timeout=10)
                content_type = response.headers.get("Content-Type", "")
                if "text/html" not in content_type:
                    print(f"    [-] Skipped (non-HTML): {url}")
                    return None
                return response
            except requests.RequestException as e:
                print(f"    [-] Request failed (attempt {retries+1}): {e}")
                retries += 1
                time.sleep(2 ** retries)
        return None

    def crawl(self):
        print(f"[★] Starting crawl at: {self.base_url}\n")
        self._crawl_recursive(self.base_url, depth=0)
        print(f"\n[✓] Crawling complete. Total unique internal links found: {len(self.discovered_urls)}")
        return self.discovered_urls

    def _crawl_recursive(self, url, depth):
        if depth > self.max_depth:
            return

        url = self.normalize_url(url)
        if url in self.visited:
            return

        self.visited.add(url)
        print(f"[+] Depth {depth} → {url}")

        response = self._request_with_retries(url)
        if not response:
            return

        self.discovered_urls.append(url)
        soup = BeautifulSoup(response.text, "lxml")
        links = soup.find_all("a", href=True)

        time.sleep(random.uniform(self.min_delay, self.max_delay))

        for tag in links:
            href = tag['href']
            next_url = urljoin(url, href)
            next_url = self.normalize_url(next_url)
            if self.is_internal(next_url) and self.is_valid(next_url):
                self._crawl_recursive(next_url, depth + 1)


if __name__ == "__main__":
    target = input("Enter URL to crawl: ").strip()
    if not target.startswith("http"):
        target = "http://" + target

    crawler = WebCrawler(target, max_depth=3)
    urls = crawler.crawl()

    with open("discovered_links.txt", "w") as f:
        for u in urls:
            f.write(u + "\n")
