#!/usr/bin/env python3
"""
Bug Bounty Recon Tool
Usage: python main.py -d example.com [options]
"""

import argparse
import sys
import os
from datetime import datetime
from modules.subdomain import SubdomainEnumerator
from modules.httpprobe import HTTPProber
from modules.portscan import PortScanner
from modules.crawler import Crawler
from modules.techdetect import TechDetector
from modules.reporter import Reporter
from config import Config


def banner():
    print("""
╦═╗╔═╗╔═╗╔═╗╔╗╔
╠╦╝║╣ ║  ║ ║║║║
╩╚═╚═╝╚═╝╚═╝╝╚╝  Bug Bounty Recon Tool
""")


def parse_args():
    parser = argparse.ArgumentParser(description="Bug Bounty Recon Tool")
    parser.add_argument("-d", "--domain", required=True, help="Target domain (e.g. example.com)")
    parser.add_argument("-o", "--output", default=None, help="Output directory (default: output/<domain>)")
    parser.add_argument("--no-subs", action="store_true", help="Skip subdomain enumeration")
    parser.add_argument("--no-http", action="store_true", help="Skip HTTP probing")
    parser.add_argument("--no-ports", action="store_true", help="Skip port scanning")
    parser.add_argument("--no-crawl", action="store_true", help="Skip URL crawling")
    parser.add_argument("--no-tech", action="store_true", help="Skip technology detection")
    parser.add_argument("--ports", default="80,443,8080,8443,8888,3000,5000", help="Ports to scan (comma-separated)")
    parser.add_argument("--threads", type=int, default=50, help="Thread count (default: 50)")
    parser.add_argument("--timeout", type=int, default=5, help="Request timeout in seconds (default: 5)")
    parser.add_argument("--wordlist", default=None, help="Custom subdomain wordlist path")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    return parser.parse_args()


def main():
    banner()
    args = parse_args()

    # Output directory
    output_dir = args.output or os.path.join("output", args.domain)
    os.makedirs(output_dir, exist_ok=True)

    config = Config(
        domain=args.domain,
        output_dir=output_dir,
        threads=args.threads,
        timeout=args.timeout,
        ports=[int(p.strip()) for p in args.ports.split(",")],
        wordlist=args.wordlist or "wordlists/subdomains.txt",
        verbose=args.verbose,
    )

    reporter = Reporter(config)
    start_time = datetime.now()
    print(f"[*] Target: {args.domain}")
    print(f"[*] Output: {output_dir}")
    print(f"[*] Started: {start_time.strftime('%Y-%m-%d %H:%M:%S')}\n")

    subdomains = [args.domain]

    # 1. Subdomain Enumeration
    if not args.no_subs:
        print("[*] Phase 1: Subdomain Enumeration")
        enumerator = SubdomainEnumerator(config)
        subdomains = enumerator.run()
        reporter.save("subdomains.txt", subdomains)
        print(f"    Found {len(subdomains)} subdomains\n")

    # 2. HTTP Probing
    live_hosts = []
    if not args.no_http:
        print("[*] Phase 2: HTTP Probing")
        prober = HTTPProber(config)
        live_hosts = prober.run(subdomains)
        reporter.save_json("live_hosts.json", live_hosts)
        print(f"    Found {len(live_hosts)} live hosts\n")

    # 3. Port Scanning
    if not args.no_ports:
        print("[*] Phase 3: Port Scanning")
        scanner = PortScanner(config)
        port_results = scanner.run(subdomains)
        reporter.save_json("ports.json", port_results)
        open_count = sum(len(v) for v in port_results.values())
        print(f"    Found {open_count} open ports across {len(port_results)} hosts\n")

    # 4. URL Crawling
    urls = []
    if not args.no_crawl and live_hosts:
        print("[*] Phase 4: URL Crawling")
        crawler = Crawler(config)
        urls = crawler.run(live_hosts)
        reporter.save("urls.txt", [u["url"] for u in urls])
        print(f"    Discovered {len(urls)} URLs\n")

    # 5. Technology Detection
    if not args.no_tech and live_hosts:
        print("[*] Phase 5: Technology Detection")
        detector = TechDetector(config)
        tech_results = detector.run(live_hosts)
        reporter.save_json("technologies.json", tech_results)
        print(f"    Analyzed {len(tech_results)} hosts\n")

    # Final Report
    elapsed = datetime.now() - start_time
    reporter.generate_summary(subdomains, live_hosts, urls)
    print(f"[+] Done! Time elapsed: {elapsed}")
    print(f"[+] Results saved to: {output_dir}/")


if __name__ == "__main__":
    main()
