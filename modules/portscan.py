"""
Port Scanner Module
Fast TCP connect scan across discovered subdomains.
"""

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from config import Config

COMMON_SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    8888: "HTTP-Alt", 9200: "Elasticsearch", 27017: "MongoDB",
    5000: "Flask/Dev", 3000: "Node/Dev",
}


class PortScanner:
    def __init__(self, config: Config):
        self.config = config

    def run(self, subdomains: list) -> dict:
        results = {}
        tasks = [(sub, port) for sub in subdomains for port in self.config.ports]

        with ThreadPoolExecutor(max_workers=self.config.threads) as executor:
            futures = {executor.submit(self._check, sub, port): (sub, port) for sub, port in tasks}
            for future in as_completed(futures):
                sub, port, is_open = future.result()
                if is_open:
                    if sub not in results:
                        results[sub] = []
                    service = COMMON_SERVICE_NAMES.get(port, "unknown")
                    results[sub].append({"port": port, "service": service})
                    if self.config.verbose:
                        print(f"    [Port] {sub}:{port} ({service}) OPEN")
        return results

    def _check(self, host: str, port: int):
        try:
            with socket.create_connection((host, port), timeout=self.config.timeout):
                return host, port, True
        except Exception:
            return host, port, False
