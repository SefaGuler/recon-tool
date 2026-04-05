"""
Subdomain Enumeration Module
Combines: wordlist brute-force + passive sources (crt.sh, HackerTarget, AlienVault)
"""

import socket
import requests
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from config import Config


class SubdomainEnumerator:
    def __init__(self, config: Config):
        self.config = config
        self.found = set()

    def run(self) -> list:
        self._passive_crtsh()
        self._passive_hackertarget()
        self._passive_alienvault()
        self._bruteforce()
        results = sorted(self.found)
        return results

    # --- Passive Sources ---

    def _passive_crtsh(self):
        try:
            url = f"https://crt.sh/?q=%.{self.config.domain}&output=json"
            r = requests.get(url, timeout=self.config.timeout)
            if r.ok:
                data = r.json()
                for entry in data:
                    name = entry.get("name_value", "")
                    for sub in name.split("\n"):
                        sub = sub.strip().lstrip("*.")
                        if sub.endswith(self.config.domain):
                            self.found.add(sub)
            if self.config.verbose:
                print(f"    [crt.sh] {len(self.found)} subdomains so far")
        except Exception as e:
            if self.config.verbose:
                print(f"    [crt.sh] Error: {e}")

    def _passive_hackertarget(self):
        try:
            url = f"https://api.hackertarget.com/hostsearch/?q={self.config.domain}"
            r = requests.get(url, timeout=self.config.timeout)
            if r.ok and "error" not in r.text.lower():
                for line in r.text.strip().splitlines():
                    parts = line.split(",")
                    if parts and parts[0].endswith(self.config.domain):
                        self.found.add(parts[0].strip())
            if self.config.verbose:
                print(f"    [HackerTarget] {len(self.found)} subdomains so far")
        except Exception as e:
            if self.config.verbose:
                print(f"    [HackerTarget] Error: {e}")

    def _passive_alienvault(self):
        try:
            url = f"https://otx.alienvault.com/api/v1/indicators/domain/{self.config.domain}/passive_dns"
            r = requests.get(url, timeout=self.config.timeout)
            if r.ok:
                data = r.json()
                for entry in data.get("passive_dns", []):
                    hostname = entry.get("hostname", "")
                    if hostname.endswith(self.config.domain):
                        self.found.add(hostname)
            if self.config.verbose:
                print(f"    [AlienVault] {len(self.found)} subdomains so far")
        except Exception as e:
            if self.config.verbose:
                print(f"    [AlienVault] Error: {e}")

    # --- Active Brute-force ---

    def _bruteforce(self):
        try:
            with open(self.config.wordlist, "r") as f:
                words = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            if self.config.verbose:
                print(f"    [Brute] Wordlist not found: {self.config.wordlist}")
            return

        def resolve(word):
            fqdn = f"{word}.{self.config.domain}"
            try:
                socket.setdefaulttimeout(2)
                socket.gethostbyname(fqdn)
                return fqdn
            except Exception:
                return None

        with ThreadPoolExecutor(max_workers=self.config.threads) as executor:
            futures = {executor.submit(resolve, w): w for w in words}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    self.found.add(result)

        if self.config.verbose:
            print(f"    [Brute] {len(self.found)} subdomains after brute-force")
