"""
HTTP Probing Module
Checks which subdomains respond over HTTP/HTTPS and collects metadata.
"""

import requests
from concurrent.futures import ThreadPoolExecutor, as_completed
from config import Config


class HTTPProber:
    def __init__(self, config: Config):
        self.config = config
        self.session = requests.Session()
        self.session.headers["User-Agent"] = config.user_agent

    def run(self, subdomains: list) -> list:
        results = []
        with ThreadPoolExecutor(max_workers=self.config.threads) as executor:
            futures = {executor.submit(self._probe, sub): sub for sub in subdomains}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    results.append(result)
                    if self.config.verbose:
                        print(f"    [HTTP] {result['url']} [{result['status_code']}] {result['title']}")
        return results

    def _probe(self, subdomain: str) -> dict | None:
        for scheme in ("https", "http"):
            url = f"{scheme}://{subdomain}"
            try:
                r = self.session.get(
                    url,
                    timeout=self.config.timeout,
                    allow_redirects=True,
                    verify=False,
                )
                title = self._extract_title(r.text)
                return {
                    "url": r.url,
                    "subdomain": subdomain,
                    "status_code": r.status_code,
                    "title": title,
                    "content_length": len(r.content),
                    "server": r.headers.get("Server", ""),
                    "redirect_url": r.url if r.url != url else None,
                    "scheme": scheme,
                }
            except Exception:
                continue
        return None

    def _extract_title(self, html: str) -> str:
        import re
        match = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
        if match:
            return match.group(1).strip()[:200]
        return ""
