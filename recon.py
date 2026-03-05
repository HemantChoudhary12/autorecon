#!/usr/bin/env python3
"""
================================================================================
  AutoRecon - Modular Bug Bounty Reconnaissance Framework
  Author  : Your Name
  Version : 1.0.0
  License : MIT
================================================================================

  Modules:
    1. Subdomain Enumeration     — passive + active DNS brute force
    2. HTTP Probing              — live host detection, status, title, tech
    3. Endpoint Discovery        — directory/path fuzzing on live hosts
    4. Secret Scanning           — detect exposed credentials, API keys, tokens
    5. Subdomain Takeover Check  — fingerprint dangling CNAMEs
    6. Report Generation         — structured JSON + Markdown output

  Usage:
    python3 recon.py -d example.com
    python3 recon.py -d example.com --modules subdomains,probe,endpoints,secrets
    python3 recon.py -d example.com --full --threads 50 --output ./results
    python3 recon.py --list targets.txt --full
================================================================================
"""

import argparse
import sys
import os
import time
import json
from datetime import datetime
from pathlib import Path

# Local modules
from modules.subdomain_enum   import SubdomainEnumerator
from modules.http_prober      import HTTPProber
from modules.endpoint_finder  import EndpointFinder
from modules.secret_scanner   import SecretScanner
from modules.takeover_checker import TakeoverChecker
from modules.reporter         import Reporter
from modules.utils            import (
    banner, print_info, print_success, print_warn,
    print_error, print_section, Colors
)


# ── CLI ────────────────────────────────────────────────────────────────────────
def parse_args():
    p = argparse.ArgumentParser(
        description="AutoRecon — Modular Bug Bounty Recon Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 recon.py -d example.com
  python3 recon.py -d example.com --full --threads 50
  python3 recon.py -d example.com --modules subdomains,probe,secrets
  python3 recon.py --list targets.txt --full --output ./results
        """
    )
    target = p.add_mutually_exclusive_group(required=True)
    target.add_argument("-d", "--domain",  help="Single target domain")
    target.add_argument("--list",          help="File with one domain per line")

    p.add_argument("--modules",   default="all",
                   help="Comma-separated: subdomains,probe,endpoints,secrets,takeover (default: all)")
    p.add_argument("--full",      action="store_true",
                   help="Enable all modules + aggressive wordlists")
    p.add_argument("--threads",   type=int, default=30,
                   help="Thread count (default: 30)")
    p.add_argument("--timeout",   type=int, default=10,
                   help="HTTP request timeout seconds (default: 10)")
    p.add_argument("--output",    default="./output",
                   help="Output directory (default: ./output)")
    p.add_argument("--wordlist",  default="",
                   help="Custom wordlist path for endpoint discovery")
    p.add_argument("--resolvers", default="",
                   help="Custom DNS resolvers file (one IP per line)")
    p.add_argument("--silent",    action="store_true",
                   help="Suppress banner and progress output")
    p.add_argument("--no-color",  action="store_true",
                   help="Disable colored output")
    return p.parse_args()


# ── MODULE RUNNER ──────────────────────────────────────────────────────────────
def run_for_domain(domain: str, args, output_dir: Path) -> dict:
    """Run all selected modules against a single domain."""

    start_time = time.time()
    results = {
        "domain"     : domain,
        "timestamp"  : datetime.utcnow().isoformat() + "Z",
        "subdomains" : [],
        "live_hosts" : [],
        "endpoints"  : [],
        "secrets"    : [],
        "takeovers"  : [],
    }

    # Determine active modules
    if args.full or args.modules.lower() == "all":
        active = {"subdomains", "probe", "endpoints", "secrets", "takeover"}
    else:
        active = set(m.strip().lower() for m in args.modules.split(","))

    domain_dir = output_dir / domain.replace(".", "_")
    domain_dir.mkdir(parents=True, exist_ok=True)

    # ── 1. SUBDOMAIN ENUMERATION ───────────────────────────────────────────────
    if "subdomains" in active:
        print_section("SUBDOMAIN ENUMERATION")
        enumerator = SubdomainEnumerator(
            domain=domain,
            threads=args.threads,
            resolvers_file=args.resolvers,
            output_dir=domain_dir,
        )
        subdomains = enumerator.run()
        results["subdomains"] = subdomains
        print_success(f"Found {len(subdomains)} subdomains")
    else:
        # Minimal set — just the apex and www
        subdomains = [domain, f"www.{domain}"]
        results["subdomains"] = subdomains

    # ── 2. HTTP PROBING ────────────────────────────────────────────────────────
    if "probe" in active:
        print_section("HTTP PROBING")
        prober = HTTPProber(
            hosts=subdomains,
            threads=args.threads,
            timeout=args.timeout,
            output_dir=domain_dir,
        )
        live_hosts = prober.run()
        results["live_hosts"] = live_hosts
        print_success(f"Found {len(live_hosts)} live hosts")
    else:
        # Assume https for the root domain
        live_hosts = [{"url": f"https://{domain}", "status": 200, "title": "", "tech": []}]
        results["live_hosts"] = live_hosts

    # ── 3. ENDPOINT DISCOVERY ──────────────────────────────────────────────────
    if "endpoints" in active and live_hosts:
        print_section("ENDPOINT DISCOVERY")
        finder = EndpointFinder(
            live_hosts=[h["url"] for h in live_hosts],
            threads=args.threads,
            timeout=args.timeout,
            wordlist=args.wordlist,
            output_dir=domain_dir,
        )
        endpoints = finder.run()
        results["endpoints"] = endpoints
        print_success(f"Discovered {len(endpoints)} endpoints")

    # ── 4. SECRET SCANNING ─────────────────────────────────────────────────────
    if "secrets" in active and live_hosts:
        print_section("SECRET SCANNING")
        scanner = SecretScanner(
            live_hosts=[h["url"] for h in live_hosts],
            threads=args.threads,
            timeout=args.timeout,
            output_dir=domain_dir,
        )
        secrets = scanner.run()
        results["secrets"] = secrets
        if secrets:
            print_warn(f"[!] Found {len(secrets)} potential secrets/credentials")
        else:
            print_success("No exposed secrets detected")

    # ── 5. SUBDOMAIN TAKEOVER ─────────────────────────────────────────────────
    if "takeover" in active and subdomains:
        print_section("SUBDOMAIN TAKEOVER CHECK")
        checker = TakeoverChecker(
            subdomains=subdomains,
            threads=args.threads,
            timeout=args.timeout,
            output_dir=domain_dir,
        )
        takeovers = checker.run()
        results["takeovers"] = takeovers
        if takeovers:
            print_warn(f"[!] Found {len(takeovers)} potential takeover candidates!")
        else:
            print_success("No takeover candidates detected")

    # ── REPORT ────────────────────────────────────────────────────────────────
    elapsed = round(time.time() - start_time, 2)
    results["elapsed_seconds"] = elapsed

    reporter = Reporter(results=results, output_dir=domain_dir)
    reporter.save_json()
    reporter.save_markdown()

    print_section("SCAN COMPLETE")
    print_info(f"Domain       : {domain}")
    print_info(f"Subdomains   : {len(results['subdomains'])}")
    print_info(f"Live Hosts   : {len(results['live_hosts'])}")
    print_info(f"Endpoints    : {len(results['endpoints'])}")
    print_info(f"Secrets      : {len(results['secrets'])}")
    print_info(f"Takeovers    : {len(results['takeovers'])}")
    print_info(f"Time         : {elapsed}s")
    print_info(f"Output       : {domain_dir}/")

    return results


# ── MAIN ───────────────────────────────────────────────────────────────────────
def main():
    args = parse_args()

    if args.no_color:
        Colors.disable()

    if not args.silent:
        banner()

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Build domain list
    if args.domain:
        domains = [args.domain.lower().strip()]
    else:
        target_file = Path(args.list)
        if not target_file.exists():
            print_error(f"Target file not found: {args.list}")
            sys.exit(1)
        domains = [
            line.strip().lower()
            for line in target_file.read_text().splitlines()
            if line.strip() and not line.startswith("#")
        ]

    print_info(f"Targets      : {len(domains)} domain(s)")
    print_info(f"Threads      : {args.threads}")
    print_info(f"Timeout      : {args.timeout}s")
    print_info(f"Output dir   : {output_dir}/")
    print()

    all_results = []
    for i, domain in enumerate(domains, 1):
        print_section(f"TARGET {i}/{len(domains)}: {domain}")
        result = run_for_domain(domain, args, output_dir)
        all_results.append(result)

    # Multi-target summary
    if len(domains) > 1:
        summary_path = output_dir / "summary.json"
        summary_path.write_text(json.dumps(all_results, indent=2))
        print_success(f"\nMulti-target summary saved to {summary_path}")


if __name__ == "__main__":
    main()
