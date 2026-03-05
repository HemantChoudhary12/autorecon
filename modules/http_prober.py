#!/usr/bin/env python3
"""
http_prober.py
==============
Probe a list of hostnames/subdomains to identify live HTTP/S services.

For each host it collects:
  - HTTP status code
  - Final URL (after redirects)
  - Page title
  - Server header
  - Detected technologies (simplified fingerprinting)
  - Response size
  - Content-Type
  - Security headers audit
  - CDN detection
"""

import re
import threading
import concurrent.futures
import requests
from pathlib import Path
from typing  import List, Dict, Any
from urllib.parse import urlparse

from .utils import print_info, print_success, print_warn, print_finding


# Disable SSL warnings for pentest contexts
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# ── Technology fingerprints ────────────────────────────────────────────────────
TECH_SIGNATURES = {
    # Headers
    "headers": {
        "X-Powered-By": {
            "PHP":        r"php",
            "ASP.NET":    r"asp\.net",
            "Express":    r"express",
        },
        "Server": {
            "Apache":     r"apache",
            "Nginx":      r"nginx",
            "IIS":        r"iis|microsoft",
            "LiteSpeed":  r"litespeed",
            "Cloudflare": r"cloudflare",
        },
        "X-Generator":   {"WordPress": r"wordpress"},
        "X-Drupal-Cache": {"Drupal":   r".*"},
    },
    # Body patterns
    "body": {
        "WordPress":   r"wp-content|wp-includes|wordpress",
        "Drupal":      r"drupal|sites/default/files",
        "Joomla":      r"joomla|/components/com_",
        "Laravel":     r"laravel_session|XSRF-TOKEN",
        "React":       r"__react|react-root|data-reactroot",
        "Angular":     r"ng-version|data-ng-|angular\.js",
        "Vue":         r"__vue__|v-app|vue\.js",
        "jQuery":      r"jquery\.min\.js|jquery-\d",
        "Bootstrap":   r"bootstrap\.min\.css|bootstrap\.min\.js",
        "Struts":      r"struts|/struts/",
        "Spring":      r"spring-security|/spring/",
        "GraphQL":     r"graphql|/graphql|__typename",
        "Swagger":     r"swagger-ui|swagger\.json|openapi\.json",
        "Jenkins":     r"jenkins|hudson",
        "Grafana":     r"grafana",
        "Kibana":      r"kibana",
    },
}

CDN_HEADERS = {
    "Cloudflare":  ["CF-RAY", "CF-Cache-Status"],
    "Fastly":      ["X-Served-By", "Fastly-Debug-Digest"],
    "Akamai":      ["X-Check-Cacheable", "X-Akamai"],
    "CloudFront":  ["X-Amz-Cf-Id", "X-Cache"],
    "Sucuri":      ["X-Sucuri-ID"],
}

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]


class HTTPProber:
    """Probe hostnames for live HTTP services and fingerprint them."""

    def __init__(self, hosts: List[str], threads: int = 30,
                 timeout: int = 10, output_dir: Path = None):
        self.hosts      = hosts
        self.threads    = threads
        self.timeout    = timeout
        self.output_dir = output_dir or Path("./output")
        self.live: List[Dict[str, Any]] = []
        self._lock      = threading.Lock()

        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            ),
        })

    # ── public ──────────────────────────────────────────────────────────────

    def run(self) -> List[Dict[str, Any]]:
        # Build URL list — try both https and http
        urls = []
        for host in self.hosts:
            if host.startswith("http://") or host.startswith("https://"):
                urls.append(host)
            else:
                urls.append(f"https://{host}")
                urls.append(f"http://{host}")

        print_info(f"Probing {len(urls)} URLs across {len(self.hosts)} hosts")

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as ex:
            futures = {ex.submit(self._probe, url): url for url in urls}
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    with self._lock:
                        # Deduplicate by final URL
                        existing = [h["url"] for h in self.live]
                        if result["url"] not in existing:
                            self.live.append(result)
                            self._print_live(result)

        # Save results
        out_txt  = self.output_dir / "live_hosts.txt"
        out_json = self.output_dir / "live_hosts.json"
        out_txt.write_text("\n".join(h["url"] for h in self.live))

        import json
        out_json.write_text(json.dumps(self.live, indent=2))

        return self.live

    # ── probe single URL ────────────────────────────────────────────────────

    def _probe(self, url: str) -> Dict[str, Any] | None:
        try:
            r = self.session.get(
                url,
                timeout=self.timeout,
                verify=False,
                allow_redirects=True,
            )

            title = self._extract_title(r.text)
            tech  = self._fingerprint(r)
            cdn   = self._detect_cdn(r.headers)
            sec_h = self._check_security_headers(r.headers)

            return {
                "url"             : r.url,
                "original_url"    : url,
                "status"          : r.status_code,
                "title"           : title,
                "server"          : r.headers.get("Server", ""),
                "content_type"    : r.headers.get("Content-Type", "").split(";")[0],
                "content_length"  : len(r.content),
                "tech"            : tech,
                "cdn"             : cdn,
                "missing_sec_headers": sec_h,
                "redirect_chain"  : [resp.url for resp in r.history],
            }

        except requests.exceptions.SSLError:
            # Retry without SSL verification already set — skip
            return None
        except (requests.exceptions.ConnectionError,
                requests.exceptions.Timeout,
                requests.exceptions.RequestException):
            return None

    # ── fingerprinting ───────────────────────────────────────────────────────

    def _extract_title(self, body: str) -> str:
        match = re.search(r"<title[^>]*>([^<]{1,200})</title>", body, re.IGNORECASE)
        if match:
            return match.group(1).strip()
        return ""

    def _fingerprint(self, response: requests.Response) -> List[str]:
        tech = set()

        # Header-based
        for header, patterns in TECH_SIGNATURES["headers"].items():
            val = response.headers.get(header, "")
            for name, pattern in patterns.items():
                if re.search(pattern, val, re.IGNORECASE):
                    tech.add(name)

        # Body-based
        body = response.text[:50_000]  # Limit to first 50KB
        for name, pattern in TECH_SIGNATURES["body"].items():
            if re.search(pattern, body, re.IGNORECASE):
                tech.add(name)

        return sorted(tech)

    def _detect_cdn(self, headers: dict) -> str:
        for cdn_name, cdn_headers in CDN_HEADERS.items():
            for h in cdn_headers:
                if h.lower() in {k.lower() for k in headers.keys()}:
                    return cdn_name
        return ""

    def _check_security_headers(self, headers: dict) -> List[str]:
        header_keys_lower = {k.lower() for k in headers.keys()}
        missing = []
        for h in SECURITY_HEADERS:
            if h.lower() not in header_keys_lower:
                missing.append(h)
        return missing

    def _print_live(self, result: Dict[str, Any]):
        status = result["status"]
        color_code = {
            200: "\033[92m",  # green
            301: "\033[94m",  # blue
            302: "\033[94m",
            403: "\033[93m",  # yellow
            401: "\033[93m",
            500: "\033[91m",  # red
        }.get(status, "\033[97m")

        tech_str = f" [{', '.join(result['tech'])}]" if result["tech"] else ""
        cdn_str  = f" CDN:{result['cdn']}" if result["cdn"] else ""

        print(f"    \033[90m[HTTP]\033[0m {color_code}{status}\033[0m  "
              f"{result['url']:<60} "
              f"\033[96m{result['title'][:40]}\033[0m"
              f"\033[93m{tech_str}\033[0m"
              f"\033[90m{cdn_str}\033[0m")
