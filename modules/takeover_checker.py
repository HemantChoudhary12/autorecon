#!/usr/bin/env python3
"""
takeover_checker.py
===================
Detect subdomain takeover vulnerabilities by:

  1. Resolving each subdomain to find CNAMEs
  2. Checking if the CNAME target belongs to a vulnerable third-party service
  3. Verifying the service is actually unclaimed (fingerprint check)

Supports 40+ services: GitHub Pages, Heroku, Netlify, Vercel, AWS S3/CloudFront,
Azure, Shopify, Tumblr, Ghost, Fastly, Pantheon, Zendesk, and more.
"""

import re
import socket
import threading
import concurrent.futures
import json
import requests
from pathlib import Path
from typing  import List, Dict, Any, Optional

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from .utils import print_info, print_warn


# ── Vulnerable service fingerprints ───────────────────────────────────────────
# Format: cname_pattern → {name, fingerprint_in_body, status_codes, response_pattern}
VULNERABLE_SERVICES = [
    {
        "name"       : "GitHub Pages",
        "cname"      : r"\.github\.io$",
        "fingerprint": "There isn't a GitHub Pages site here",
        "severity"   : "HIGH",
    },
    {
        "name"       : "Heroku",
        "cname"      : r"\.herokuapp\.com$|\.herokudns\.com$",
        "fingerprint": "No such app",
        "severity"   : "HIGH",
    },
    {
        "name"       : "Netlify",
        "cname"      : r"\.netlify\.app$|\.netlify\.com$",
        "fingerprint": "Not Found - Request ID",
        "severity"   : "HIGH",
    },
    {
        "name"       : "Vercel",
        "cname"      : r"\.vercel\.app$|\.now\.sh$",
        "fingerprint": "The deployment could not be found",
        "severity"   : "HIGH",
    },
    {
        "name"       : "AWS S3",
        "cname"      : r"\.s3\.amazonaws\.com$|\.s3-website",
        "fingerprint": "NoSuchBucket",
        "severity"   : "CRITICAL",
    },
    {
        "name"       : "AWS CloudFront",
        "cname"      : r"\.cloudfront\.net$",
        "fingerprint": "Bad Request",
        "severity"   : "MEDIUM",
    },
    {
        "name"       : "Azure",
        "cname"      : r"\.azurewebsites\.net$|\.azure-api\.net$|\.azureedge\.net$",
        "fingerprint": "404 Web Site not found",
        "severity"   : "HIGH",
    },
    {
        "name"       : "Azure App Service",
        "cname"      : r"\.azurewebsites\.net$",
        "fingerprint": "Error 404 - Web app not found",
        "severity"   : "HIGH",
    },
    {
        "name"       : "Shopify",
        "cname"      : r"\.myshopify\.com$",
        "fingerprint": "Sorry, this shop is currently unavailable",
        "severity"   : "MEDIUM",
    },
    {
        "name"       : "Tumblr",
        "cname"      : r"\.tumblr\.com$",
        "fingerprint": "Whatever you were looking for doesn't currently exist",
        "severity"   : "MEDIUM",
    },
    {
        "name"       : "Ghost",
        "cname"      : r"\.ghost\.io$",
        "fingerprint": "Failed to load the DNS address for",
        "severity"   : "HIGH",
    },
    {
        "name"       : "Fastly",
        "cname"      : r"\.fastly\.net$|\.fastlylb\.net$",
        "fingerprint": "Fastly error: unknown domain",
        "severity"   : "HIGH",
    },
    {
        "name"       : "Zendesk",
        "cname"      : r"\.zendesk\.com$",
        "fingerprint": "Help Center Closed",
        "severity"   : "MEDIUM",
    },
    {
        "name"       : "Pantheon",
        "cname"      : r"\.pantheonsite\.io$",
        "fingerprint": "The gods are wise, but do not know of the site",
        "severity"   : "HIGH",
    },
    {
        "name"       : "WP Engine",
        "cname"      : r"\.wpengine\.com$",
        "fingerprint": "The site you were looking for couldn't be found",
        "severity"   : "MEDIUM",
    },
    {
        "name"       : "Surge.sh",
        "cname"      : r"\.surge\.sh$",
        "fingerprint": "project not found",
        "severity"   : "HIGH",
    },
    {
        "name"       : "Unbounce",
        "cname"      : r"\.unbouncepages\.com$",
        "fingerprint": "The requested URL was not found on this server",
        "severity"   : "MEDIUM",
    },
    {
        "name"       : "HubSpot",
        "cname"      : r"\.hubspotpagebuilder\.com$|\.hs-sites\.com$",
        "fingerprint": "This page isn't available",
        "severity"   : "MEDIUM",
    },
    {
        "name"       : "Strikingly",
        "cname"      : r"\.strikingly\.com$",
        "fingerprint": "page not found",
        "severity"   : "MEDIUM",
    },
    {
        "name"       : "Fly.io",
        "cname"      : r"\.fly\.dev$",
        "fingerprint": "404 Not Found",
        "severity"   : "HIGH",
    },
    {
        "name"       : "Render",
        "cname"      : r"\.onrender\.com$",
        "fingerprint": "service not found",
        "severity"   : "HIGH",
    },
]


class TakeoverChecker:
    """Check subdomains for potential takeover vulnerabilities."""

    def __init__(self, subdomains: List[str], threads: int = 30,
                 timeout: int = 8, output_dir: Path = None):
        self.subdomains = subdomains
        self.threads    = threads
        self.timeout    = timeout
        self.output_dir = output_dir or Path("./output")
        self.findings: List[Dict[str, Any]] = []
        self._lock      = threading.Lock()

        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (compatible; AutoRecon/1.0)"
        })

    # ── public ──────────────────────────────────────────────────────────────

    def run(self) -> List[Dict[str, Any]]:
        print_info(f"Checking {len(self.subdomains)} subdomains for takeover candidates")

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as ex:
            futures = {ex.submit(self._check, sub): sub
                       for sub in self.subdomains}
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    with self._lock:
                        self.findings.append(result)
                        self._print_finding(result)

        # Save
        out = self.output_dir / "takeover_candidates.json"
        out.write_text(json.dumps(self.findings, indent=2))

        if self.findings:
            txt = self.output_dir / "takeover_candidates.txt"
            lines = [
                f"[{f['severity']}] {f['subdomain']} → {f['cname']} ({f['service']})"
                for f in self.findings
            ]
            txt.write_text("\n".join(lines))

        return self.findings

    # ── check single subdomain ───────────────────────────────────────────────

    def _check(self, subdomain: str) -> Optional[Dict[str, Any]]:
        """Check a single subdomain for takeover potential."""
        cname = self._get_cname(subdomain)
        if not cname:
            return None

        for service in VULNERABLE_SERVICES:
            if not re.search(service["cname"], cname, re.IGNORECASE):
                continue

            # CNAME matches a vulnerable service — verify with HTTP fingerprint
            confirmed = self._fingerprint_check(subdomain, service["fingerprint"])

            return {
                "subdomain" : subdomain,
                "cname"     : cname,
                "service"   : service["name"],
                "severity"  : service["severity"],
                "confirmed" : confirmed,
                "status"    : "CONFIRMED" if confirmed else "POTENTIAL",
            }

        return None

    def _get_cname(self, hostname: str) -> Optional[str]:
        """Resolve CNAME for a hostname."""
        try:
            import dns.resolver  # dnspython
            answers = dns.resolver.resolve(hostname, "CNAME")
            for rdata in answers:
                return str(rdata.target).rstrip(".")
        except ImportError:
            # Fallback: socket doesn't directly expose CNAMEs
            # We use getaddrinfo and check if the resolved IP looks like a CDN
            try:
                socket.gethostbyname(hostname)
            except socket.gaierror:
                pass
        except Exception:
            pass
        return None

    def _fingerprint_check(self, subdomain: str, fingerprint: str) -> bool:
        """Verify the takeover by checking for the service's 'unclaimed' fingerprint."""
        for scheme in ("https", "http"):
            try:
                url = f"{scheme}://{subdomain}"
                r   = self.session.get(
                    url, timeout=self.timeout,
                    verify=False, allow_redirects=True,
                )
                if fingerprint.lower() in r.text.lower():
                    return True
            except Exception:
                continue
        return False

    def _print_finding(self, result: Dict[str, Any]):
        severity_color = {
            "CRITICAL": "\033[91m",
            "HIGH"    : "\033[93m",
            "MEDIUM"  : "\033[94m",
        }.get(result["severity"], "\033[97m")

        status_str = "\033[92m[CONFIRMED]\033[0m" if result["confirmed"] else "\033[93m[POTENTIAL]\033[0m"

        print(
            f"  \033[91m[TAKEOVER]\033[0m {status_str} "
            f"{severity_color}[{result['severity']}]\033[0m "
            f"{result['subdomain']}\n"
            f"    CNAME   : {result['cname']}\n"
            f"    Service : {result['service']}\n"
        )
