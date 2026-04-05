"""
Technology Detection Module
Fingerprints web technologies from HTTP headers, cookies, and HTML content.
"""

import re
import requests
from config import Config

SIGNATURES = {
    "WordPress": [
        (r"wp-content|wp-includes", "html"),
        (r"WordPress", "html"),
    ],
    "Drupal": [
        (r"Drupal", "html"),
        (r"X-Generator: Drupal", "headers"),
    ],
    "Joomla": [
        (r"/components/com_", "html"),
    ],
    "Laravel": [
        (r"laravel_session", "cookies"),
        (r"Laravel", "headers"),
    ],
    "Django": [
        (r"csrfmiddlewaretoken", "html"),
        (r"django", "headers"),
    ],
    "Rails": [
        (r"_rails_session|_session_id", "cookies"),
        (r"X-Powered-By: Phusion Passenger", "headers"),
    ],
    "React": [
        (r"__react|data-reactroot|data-reactid", "html"),
    ],
    "Angular": [
        (r"ng-version|ng-app|angular", "html"),
    ],
    "Vue.js": [
        (r"__vue__|data-v-", "html"),
    ],
    "jQuery": [
        (r"jquery", "html"),
    ],
    "Bootstrap": [
        (r"bootstrap\.min\.css|bootstrap\.min\.js", "html"),
    ],
    "Nginx": [
        (r"nginx", "headers"),
    ],
    "Apache": [
        (r"Apache", "headers"),
    ],
    "IIS": [
        (r"Microsoft-IIS", "headers"),
    ],
    "PHP": [
        (r"X-Powered-By: PHP", "headers"),
        (r"\.php", "html"),
    ],
    "ASP.NET": [
        (r"X-Powered-By: ASP\.NET|__VIEWSTATE|__doPostBack", "html"),
        (r"ASP\.NET", "headers"),
    ],
    "Cloudflare": [
        (r"cf-ray|__cfduid|cf-cache-status", "headers"),
        (r"cloudflare", "headers"),
    ],
    "GraphQL": [
        (r"/graphql", "html"),
        (r"__typename", "html"),
    ],
    "Next.js": [
        (r"__NEXT_DATA__|/_next/", "html"),
    ],
    "Gatsby": [
        (r"gatsby-", "html"),
    ],
}


class TechDetector:
    def __init__(self, config: Config):
        self.config = config
        self.session = requests.Session()
        self.session.headers["User-Agent"] = config.user_agent

    def run(self, live_hosts: list) -> dict:
        results = {}
        for host_info in live_hosts:
            url = host_info["url"]
            detected = self._detect(url)
            results[url] = detected
            if self.config.verbose and detected:
                print(f"    [Tech] {url}: {', '.join(detected)}")
        return results

    def _detect(self, url: str) -> list:
        try:
            r = self.session.get(url, timeout=self.config.timeout, verify=False, allow_redirects=True)
        except Exception:
            return []

        html = r.text.lower()
        headers_str = " ".join(f"{k}: {v}" for k, v in r.headers.items()).lower()
        cookies_str = " ".join(r.cookies.keys()).lower()

        detected = []
        for tech, patterns in SIGNATURES.items():
            for pattern, source in patterns:
                if source == "html" and re.search(pattern, html, re.IGNORECASE):
                    detected.append(tech)
                    break
                elif source == "headers" and re.search(pattern, headers_str, re.IGNORECASE):
                    detected.append(tech)
                    break
                elif source == "cookies" and re.search(pattern, cookies_str, re.IGNORECASE):
                    detected.append(tech)
                    break

        return list(set(detected))
