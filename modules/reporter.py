"""
Reporter Module
Saves results to files and generates a summary report.
"""

import json
import os
from datetime import datetime
from config import Config


class Reporter:
    def __init__(self, config: Config):
        self.config = config

    def save(self, filename: str, lines: list):
        path = os.path.join(self.config.output_dir, filename)
        with open(path, "w") as f:
            for line in lines:
                f.write(str(line) + "\n")
        if self.config.verbose:
            print(f"    [Report] Saved {path}")

    def save_json(self, filename: str, data):
        path = os.path.join(self.config.output_dir, filename)
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
        if self.config.verbose:
            print(f"    [Report] Saved {path}")

    def generate_summary(self, subdomains: list, live_hosts: list, urls: list):
        path = os.path.join(self.config.output_dir, "summary.md")
        interesting_urls = [u for u in urls if u.get("interesting")]

        lines = [
            f"# Recon Summary: {self.config.domain}",
            f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "",
            "## Statistics",
            f"- Subdomains found: {len(subdomains)}",
            f"- Live HTTP hosts: {len(live_hosts)}",
            f"- URLs discovered: {len(urls)}",
            f"- Interesting URLs: {len(interesting_urls)}",
            "",
            "## Live Hosts",
        ]

        for host in sorted(live_hosts, key=lambda h: h.get("status_code", 0)):
            lines.append(
                f"- [{host['url']}]({host['url']}) "
                f"[{host.get('status_code', '?')}] "
                f"| {host.get('title', '')} "
                f"| Server: {host.get('server', 'unknown')}"
            )

        if interesting_urls:
            lines += ["", "## Interesting URLs"]
            for u in interesting_urls:
                lines.append(f"- {u['url']}")

        lines += ["", "## Subdomains"]
        for sub in subdomains:
            lines.append(f"- {sub}")

        with open(path, "w") as f:
            f.write("\n".join(lines))

        print(f"\n[+] Summary report: {path}")
