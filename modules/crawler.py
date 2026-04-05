"""
URL Crawler Module
Crawls live hosts and extracts links, forms, and JS files.
"""

import re
import requests
from urllib.parse import urljoin, urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from config import Config

INTERESTING_EXTENSIONS = {".js", ".json", ".xml", ".yaml", ".yml", ".env", ".bak", ".sql", ".log"}
INTERESTING_PATHS = {"/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/api", "/graphql"}


class Crawler:
    def __init__(self, config: Config):
        self.config = config
        self.session = requests.Session()
        self.session.headers["User-Agent"] = config.user_agent
        self.visited = set()
        self.results = []

    def run(self, live_hosts: list) -> list:
        with ThreadPoolExecutor(max_workers=self.config.threads) as executor:
            futures = [executor.submit(self._crawl_host, h) for h in live_hosts]
            for future in as_completed(futures):
                future.result()

        # Also check interesting static paths
        self._check_interesting_paths(live_hosts)
        return self.results

    def _crawl_host(self, host_info: dict):
        base_url = host_info["url"]
        try:
            r = self.session.get(base_url, timeout=self.config.timeout, verify=False)
            urls = self._extract_urls(r.text, base_url)
            for url in urls:
                if url not in self.visited:
                    self.visited.add(url)
                    ext = self._get_extension(url)
                    self.results.append({
                        "url": url,
                        "source": base_url,
                        "interesting": ext in INTERESTING_EXTENSIONS,
                    })
                    if self.config.verbose and ext in INTERESTING_EXTENSIONS:
                        print(f"    [Crawl] Interesting: {url}")
        except Exception as e:
            if self.config.verbose:
                print(f"    [Crawl] Error on {base_url}: {e}")

    def _check_interesting_paths(self, live_hosts: list):
        def check(host_info, path):
            base_url = host_info["url"].rstrip("/")
            url = base_url + path
            try:
                r = self.session.get(url, timeout=self.config.timeout, verify=False)
                if r.status_code == 200:
                    self.results.append({"url": url, "source": "interesting_paths", "status": 200, "interesting": True})
                    if self.config.verbose:
                        print(f"    [Crawl] Found: {url} [200]")
            except Exception:
                pass

        with ThreadPoolExecutor(max_workers=self.config.threads) as executor:
            for host_info in live_hosts:
                for path in INTERESTING_PATHS:
                    executor.submit(check, host_info, path)

    def _extract_urls(self, html: str, base_url: str) -> list:
        urls = []
        parsed_base = urlparse(base_url)

        # href and src attributes
        for match in re.finditer(r'(?:href|src|action)=["\']([^"\']+)["\']', html, re.IGNORECASE):
            url = match.group(1)
            if url.startswith("javascript:") or url.startswith("mailto:"):
                continue
            full_url = urljoin(base_url, url)
            if urlparse(full_url).netloc == parsed_base.netloc:
                urls.append(full_url)

        # Inline JS strings that look like paths
        for match in re.finditer(r'["\'](/[a-zA-Z0-9_\-./]+)["\']', html):
            path = match.group(1)
            full_url = urljoin(base_url, path)
            if urlparse(full_url).netloc == parsed_base.netloc:
                urls.append(full_url)

        return list(set(urls))

    def _get_extension(self, url: str) -> str:
        path = urlparse(url).path
        dot = path.rfind(".")
        if dot != -1:
            return path[dot:].lower()
        return ""
