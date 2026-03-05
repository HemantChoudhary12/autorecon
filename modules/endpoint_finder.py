#!/usr/bin/env python3
"""
endpoint_finder.py
==================
Discover hidden endpoints, admin panels, API routes, backup files,
and sensitive paths across live hosts.

Strategy:
  1. Crawl the target to extract linked paths
  2. Wayback Machine — fetch archived URLs
  3. Directory fuzzing with categorised wordlists
  4. JS file parsing — extract endpoints from JavaScript
  5. API schema discovery — /swagger.json, /openapi.json, /graphql
"""

import re
import json
import threading
import concurrent.futures
import requests
from pathlib import Path
from typing  import List, Dict, Any, Set
from urllib.parse import urljoin, urlparse, urlencode

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from .utils import print_info, print_warn, print_finding


# ── Categorised path wordlist ──────────────────────────────────────────────────
PATHS = {
    "admin_panels": [
        "admin", "administrator", "admin/login", "admin/dashboard",
        "wp-admin", "wp-login.php", "backend", "manager", "control",
        "cpanel", "panel", "phpmyadmin", "adminer", "webadmin",
        "siteadmin", "manage", "management", "superadmin",
    ],
    "api_endpoints": [
        "api", "api/v1", "api/v2", "api/v3", "api/latest",
        "rest", "rest/v1", "rest/v2", "graphql", "gql",
        "api/users", "api/user", "api/auth", "api/login",
        "api/register", "api/admin", "api/config", "api/health",
        "api/status", "api/docs", "api/swagger", "api/keys",
        "api/tokens", "api/payments", "api/orders", "api/products",
        "v1", "v2", "v3", "internal/api",
    ],
    "sensitive_files": [
        ".env", ".env.local", ".env.production", ".env.backup",
        ".env.example", "config.php", "config.js", "config.json",
        "configuration.php", "settings.php", "database.php",
        "wp-config.php", "web.config", "app.config",
        ".git/HEAD", ".git/config", ".svn/entries",
        ".htaccess", ".htpasswd", "robots.txt", "sitemap.xml",
        "crossdomain.xml", "clientaccesspolicy.xml",
        "package.json", "composer.json", "Gemfile",
        "requirements.txt", "Dockerfile", "docker-compose.yml",
        ".DS_Store", "thumbs.db", "desktop.ini",
    ],
    "backup_files": [
        "backup.zip", "backup.tar.gz", "backup.sql", "db.sql",
        "database.sql", "dump.sql", "site.zip", "www.zip",
        "backup/", "backups/", "old/", "archive/",
        "index.php.bak", "index.bak", "config.bak",
    ],
    "api_schemas": [
        "swagger.json", "swagger.yaml", "openapi.json", "openapi.yaml",
        "api-docs", "api-docs.json", "docs/api.json",
        "v1/swagger.json", "v2/swagger.json", "v3/swagger.json",
        ".well-known/openid-configuration",
        ".well-known/oauth-authorization-server",
    ],
    "cloud_metadata": [
        "latest/meta-data/",           # AWS IMDS
        "computeMetadata/v1/",         # GCP metadata
        "metadata/instance",           # Azure IMDS
        "metadata/v1/",
        "odata/v1/",
        "actuator",                    # Spring Boot
        "actuator/env", "actuator/beans", "actuator/health",
        "actuator/mappings", "actuator/info", "actuator/metrics",
        "jolokia", "jolokia/list",
        "console",                     # H2 DB console
        "h2-console",
    ],
    "debug_dev": [
        "debug", "test", "dev", "development", "staging",
        "phpinfo.php", "info.php", "test.php", "server-status",
        "server-info", "status", "health", "healthcheck",
        "ping", "version", "build", "_debug", "__debug__",
        "trace", "metrics",
    ],
}


class EndpointFinder:
    """Discover hidden endpoints across live hosts."""

    def __init__(self, live_hosts: List[str], threads: int = 30,
                 timeout: int = 10, wordlist: str = "",
                 output_dir: Path = None):
        self.hosts      = live_hosts
        self.threads    = threads
        self.timeout    = timeout
        self.output_dir = output_dir or Path("./output")
        self.found: List[Dict[str, Any]] = []
        self._lock      = threading.Lock()

        # Load custom wordlist or use built-in
        self.paths = self._load_paths(wordlist)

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
        for base_url in self.hosts:
            print_info(f"Endpoint discovery : {base_url}")
            self._wayback(base_url)
            self._fuzz(base_url)
            self._extract_js_endpoints(base_url)

        # Save
        out = self.output_dir / "endpoints.json"
        out.write_text(json.dumps(self.found, indent=2))

        txt = self.output_dir / "endpoints.txt"
        txt.write_text("\n".join(
            f"[{e['status']}] {e['url']} ({e['category']})"
            for e in self.found
        ))

        return self.found

    # ── Wayback Machine ──────────────────────────────────────────────────────

    def _wayback(self, base_url: str):
        """Fetch URLs archived in Wayback Machine."""
        domain = urlparse(base_url).netloc
        try:
            url = (
                f"http://web.archive.org/cdx/search/cdx"
                f"?url={domain}/*&output=json&fl=original&collapse=urlkey&limit=500"
            )
            r = requests.get(url, timeout=20,
                             headers={"User-Agent": "AutoRecon/1.0"})
            if r.status_code == 200:
                data = r.json()
                paths_seen: Set[str] = set()
                for row in data[1:]:  # Skip header
                    archived_url = row[0]
                    parsed = urlparse(archived_url)
                    path = parsed.path
                    if path and path not in paths_seen and len(path) < 200:
                        paths_seen.add(path)

                print_info(f"  Wayback Machine : {len(paths_seen)} archived paths")

                # Probe a sample of archived paths
                probe_paths = list(paths_seen)[:100]
                self._probe_paths(base_url, probe_paths, category="wayback")

        except Exception as e:
            print_warn(f"Wayback failed: {e}")

    # ── Directory fuzzing ────────────────────────────────────────────────────

    def _fuzz(self, base_url: str):
        """Fuzz directories from the categorised wordlist."""
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as ex:
            futures = {}
            for category, paths in self.paths.items():
                for path in paths:
                    url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
                    futures[ex.submit(self._probe_url, url, category)] = url

            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    with self._lock:
                        self.found.append(result)
                        self._print_finding(result)

    def _probe_paths(self, base_url: str, paths: List[str], category: str):
        """Probe a list of paths against base_url."""
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as ex:
            futures = {
                ex.submit(self._probe_url,
                          urljoin(base_url.rstrip("/") + "/", p.lstrip("/")),
                          category): p
                for p in paths
            }
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    with self._lock:
                        self.found.append(result)
                        self._print_finding(result)

    def _probe_url(self, url: str, category: str) -> Dict[str, Any] | None:
        """Probe a single URL. Return result if interesting status code."""
        try:
            r = self.session.get(
                url, timeout=self.timeout,
                verify=False, allow_redirects=False,
            )
            # Interesting status codes (not 404)
            if r.status_code not in (404, 400, 410):
                return {
                    "url"      : url,
                    "status"   : r.status_code,
                    "size"     : len(r.content),
                    "category" : category,
                    "redirect" : r.headers.get("Location", "") if r.status_code in (301,302,303,307,308) else "",
                }
        except Exception:
            pass
        return None

    # ── JS endpoint extraction ───────────────────────────────────────────────

    def _extract_js_endpoints(self, base_url: str):
        """Crawl JS files and extract API endpoints via regex."""
        try:
            r = self.session.get(base_url, timeout=self.timeout, verify=False)

            # Find JS files
            js_files = re.findall(
                r'src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', r.text, re.IGNORECASE
            )

            for js_path in js_files[:20]:  # Limit to 20 JS files
                js_url = urljoin(base_url, js_path)
                self._parse_js(js_url, base_url)

        except Exception as e:
            print_warn(f"JS extraction failed on {base_url}: {e}")

    def _parse_js(self, js_url: str, base_url: str):
        """Download and parse a JS file for API endpoint patterns."""
        try:
            r = self.session.get(js_url, timeout=self.timeout, verify=False)
            body = r.text

            # Patterns for API paths in JS source
            patterns = [
                r'["\'](/api/[a-zA-Z0-9/_\-\.]{3,80})["\']',
                r'["\'](/v\d+/[a-zA-Z0-9/_\-\.]{3,80})["\']',
                r'["\'](/rest/[a-zA-Z0-9/_\-\.]{3,80})["\']',
                r'["\'](/graphql[a-zA-Z0-9/_\-\.]{0,40})["\']',
                r'fetch\(["\']([/a-zA-Z0-9/_\-\.]{4,80})["\']',
                r'axios\.[a-z]+\(["\']([/a-zA-Z0-9/_\-\.]{4,80})["\']',
                r'url:\s*["\']([/a-zA-Z0-9/_\-\.]{4,80})["\']',
            ]

            found_paths: Set[str] = set()
            for pattern in patterns:
                for match in re.finditer(pattern, body):
                    path = match.group(1)
                    if path not in found_paths:
                        found_paths.add(path)

            if found_paths:
                print_info(f"  JS: {js_url} → {len(found_paths)} endpoint(s)")
                self._probe_paths(base_url, list(found_paths), category="js_extracted")

        except Exception:
            pass

    # ── helpers ──────────────────────────────────────────────────────────────

    def _load_paths(self, custom_wordlist: str) -> Dict[str, List[str]]:
        """Load paths from custom wordlist or use built-in."""
        if custom_wordlist and Path(custom_wordlist).exists():
            lines = Path(custom_wordlist).read_text().splitlines()
            return {"custom": [l.strip() for l in lines if l.strip()]}
        return PATHS

    def _print_finding(self, result: Dict[str, Any]):
        status = result["status"]
        color  = {
            200: "\033[92m", 201: "\033[92m",
            301: "\033[94m", 302: "\033[94m",
            401: "\033[93m", 403: "\033[93m",
            500: "\033[91m",
        }.get(status, "\033[97m")
        print(f"    \033[90m[ENDPOINT]\033[0m {color}{status}\033[0m  "
              f"{result['url']:<70}  "
              f"\033[90m({result['category']}) {result['size']}b\033[0m")
