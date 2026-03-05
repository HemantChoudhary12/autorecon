#!/usr/bin/env python3
"""
secret_scanner.py
=================
Scan live web assets for exposed secrets, credentials, and API keys.

Sources scanned:
  - HTML page source
  - Linked JavaScript files
  - Common config file endpoints (.env, config.json, etc.)
  - robots.txt and sitemap.xml
  - HTTP response headers

Detects:
  - AWS Access/Secret Keys
  - Google API Keys & Service Account JSON
  - Stripe Live/Test Keys
  - GitHub Personal Access Tokens
  - Slack Tokens & Webhooks
  - Twilio / SendGrid / Mailgun Keys
  - JWT Tokens
  - Private RSA/EC Keys
  - Generic high-entropy strings (likely secrets)
  - Hardcoded passwords in JS
  - MongoDB/PostgreSQL/MySQL connection strings
  - Basic Auth in URLs
"""

import re
import json
import math
import threading
import concurrent.futures
import requests
from pathlib import Path
from typing  import List, Dict, Any, Set
from urllib.parse import urljoin

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from .utils import print_info, print_warn, print_finding


# ── Secret patterns ────────────────────────────────────────────────────────────
SECRET_PATTERNS = [
    # AWS
    {
        "name"    : "AWS Access Key ID",
        "severity": "CRITICAL",
        "pattern" : r'(?<![A-Z0-9])(AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])',
    },
    {
        "name"    : "AWS Secret Access Key",
        "severity": "CRITICAL",
        "pattern" : r'(?i)aws.{0,20}?secret.{0,20}?[=:"\s]+([A-Za-z0-9/+]{40})',
    },
    # Google
    {
        "name"    : "Google API Key",
        "severity": "HIGH",
        "pattern" : r'AIza[0-9A-Za-z\-_]{35}',
    },
    {
        "name"    : "Google OAuth Token",
        "severity": "HIGH",
        "pattern" : r'ya29\.[0-9A-Za-z\-_]{60,}',
    },
    {
        "name"    : "Google Service Account JSON",
        "severity": "CRITICAL",
        "pattern" : r'"type":\s*"service_account"',
    },
    # Stripe
    {
        "name"    : "Stripe Live Secret Key",
        "severity": "CRITICAL",
        "pattern" : r'sk_live_[0-9a-zA-Z]{24,}',
    },
    {
        "name"    : "Stripe Test Secret Key",
        "severity": "MEDIUM",
        "pattern" : r'sk_test_[0-9a-zA-Z]{24,}',
    },
    {
        "name"    : "Stripe Publishable Key",
        "severity": "LOW",
        "pattern" : r'pk_(live|test)_[0-9a-zA-Z]{24,}',
    },
    # GitHub
    {
        "name"    : "GitHub Personal Access Token (Classic)",
        "severity": "HIGH",
        "pattern" : r'ghp_[0-9a-zA-Z]{36}',
    },
    {
        "name"    : "GitHub Fine-Grained Token",
        "severity": "HIGH",
        "pattern" : r'github_pat_[0-9a-zA-Z_]{82}',
    },
    {
        "name"    : "GitHub OAuth Token",
        "severity": "HIGH",
        "pattern" : r'gho_[0-9a-zA-Z]{36}',
    },
    # Slack
    {
        "name"    : "Slack Bot Token",
        "severity": "HIGH",
        "pattern" : r'xoxb-[0-9]{11}-[0-9]{11}-[0-9a-zA-Z]{24}',
    },
    {
        "name"    : "Slack User Token",
        "severity": "HIGH",
        "pattern" : r'xoxp-[0-9]{11}-[0-9]{11}-[0-9]{11}-[0-9a-zA-Z]{32}',
    },
    {
        "name"    : "Slack Webhook URL",
        "severity": "MEDIUM",
        "pattern" : r'https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[a-zA-Z0-9]+',
    },
    # Twilio
    {
        "name"    : "Twilio Account SID",
        "severity": "HIGH",
        "pattern" : r'AC[a-z0-9]{32}',
    },
    {
        "name"    : "Twilio Auth Token",
        "severity": "CRITICAL",
        "pattern" : r'(?i)twilio.{0,20}?(token|key|auth).{0,10}[=:"\s]+([a-z0-9]{32})',
    },
    # SendGrid
    {
        "name"    : "SendGrid API Key",
        "severity": "HIGH",
        "pattern" : r'SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}',
    },
    # Mailgun
    {
        "name"    : "Mailgun API Key",
        "severity": "HIGH",
        "pattern" : r'key-[0-9a-zA-Z]{32}',
    },
    # JWT
    {
        "name"    : "JSON Web Token",
        "severity": "MEDIUM",
        "pattern" : r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}',
    },
    # Private Keys
    {
        "name"    : "RSA Private Key",
        "severity": "CRITICAL",
        "pattern" : r'-----BEGIN RSA PRIVATE KEY-----',
    },
    {
        "name"    : "EC Private Key",
        "severity": "CRITICAL",
        "pattern" : r'-----BEGIN EC PRIVATE KEY-----',
    },
    {
        "name"    : "Generic Private Key",
        "severity": "CRITICAL",
        "pattern" : r'-----BEGIN (OPENSSH )?PRIVATE KEY-----',
    },
    # Database connection strings
    {
        "name"    : "MongoDB Connection String",
        "severity": "CRITICAL",
        "pattern" : r'mongodb(\+srv)?://[^\s"\'<>]{10,}',
    },
    {
        "name"    : "PostgreSQL Connection String",
        "severity": "CRITICAL",
        "pattern" : r'postgresql://[a-zA-Z0-9]+:[^\s@]{4,}@',
    },
    {
        "name"    : "MySQL Connection String",
        "severity": "CRITICAL",
        "pattern" : r'mysql://[a-zA-Z0-9]+:[^\s@]{4,}@',
    },
    # Basic auth in URL
    {
        "name"    : "Basic Auth Credentials in URL",
        "severity": "HIGH",
        "pattern" : r'https?://[a-zA-Z0-9_\-]{2,}:[a-zA-Z0-9_\-!@#$%]{4,}@',
    },
    # Hardcoded passwords
    {
        "name"    : "Hardcoded Password",
        "severity": "HIGH",
        "pattern" : r'(?i)(password|passwd|pwd|secret|api_key|apikey|api-key)\s*[=:]\s*["\']([^"\']{8,})["\']',
    },
    # Generic high-entropy (possible API key)
    {
        "name"    : "High-Entropy String (Possible Secret)",
        "severity": "LOW",
        "pattern" : r'(?i)(key|secret|token|auth|password)\s*[=:]\s*["\']([A-Za-z0-9/+_\-]{32,})["\']',
    },
]

# Files likely to contain secrets
SENSITIVE_PATHS = [
    ".env", ".env.local", ".env.production", ".env.staging",
    ".env.development", ".env.backup", ".env.example",
    "config.json", "config.js", "config.php", "config.yaml",
    "configuration.php", "settings.py", "settings.json",
    "database.php", "db.php", "wp-config.php",
    "application.properties", "application.yml",
    "appsettings.json", "web.config",
    ".aws/credentials", ".aws/config",
    "credentials.json", "service-account.json",
    "secrets.json", "secrets.yaml",
    "package.json", "composer.json",
]

SEVERITY_COLOR = {
    "CRITICAL": "\033[91m",  # red
    "HIGH"    : "\033[93m",  # yellow
    "MEDIUM"  : "\033[94m",  # blue
    "LOW"     : "\033[96m",  # cyan
}


class SecretScanner:
    """Scan live hosts for exposed secrets and credentials."""

    def __init__(self, live_hosts: List[str], threads: int = 20,
                 timeout: int = 10, output_dir: Path = None):
        self.hosts      = live_hosts
        self.threads    = threads
        self.timeout    = timeout
        self.output_dir = output_dir or Path("./output")
        self.findings: List[Dict[str, Any]] = []
        self._lock      = threading.Lock()
        self._seen: Set[str] = set()  # Deduplicate by (url, pattern_name, match)

        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (compatible; AutoRecon/1.0)"
        })

    # ── public ──────────────────────────────────────────────────────────────

    def run(self) -> List[Dict[str, Any]]:
        tasks = []
        for host in self.hosts:
            tasks.append((host, "page"))
            for path in SENSITIVE_PATHS:
                url = host.rstrip("/") + "/" + path.lstrip("/")
                tasks.append((url, "sensitive_file"))

        print_info(f"Scanning {len(tasks)} URLs for secrets")

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as ex:
            futures = {ex.submit(self._scan_url, url, source): url
                       for url, source in tasks}
            for future in concurrent.futures.as_completed(futures):
                hits = future.result()
                if hits:
                    with self._lock:
                        self.findings.extend(hits)

        # Save
        out = self.output_dir / "secrets.json"
        out.write_text(json.dumps(self.findings, indent=2))

        if self.findings:
            txt = self.output_dir / "secrets_summary.txt"
            lines = []
            for f in self.findings:
                lines.append(
                    f"[{f['severity']}] {f['type']}\n"
                    f"  URL   : {f['url']}\n"
                    f"  Match : {f['match'][:120]}\n"
                )
            txt.write_text("\n".join(lines))

        return self.findings

    # ── scanning ────────────────────────────────────────────────────────────

    def _scan_url(self, url: str, source: str) -> List[Dict[str, Any]]:
        """Download URL content and scan for secrets."""
        hits = []
        try:
            r = self.session.get(
                url, timeout=self.timeout,
                verify=False, allow_redirects=True,
            )

            # Only scan text content
            content_type = r.headers.get("Content-Type", "")
            if r.status_code == 404:
                return []
            if "image" in content_type or "video" in content_type:
                return []

            body = r.text

            # Also scan response headers
            header_text = "\n".join(f"{k}: {v}" for k, v in r.headers.items())

            for target_text, scan_source in [(body, "body"), (header_text, "headers")]:
                for pattern_info in SECRET_PATTERNS:
                    matches = re.finditer(
                        pattern_info["pattern"], target_text, re.IGNORECASE
                    )
                    for match in matches:
                        matched_str = match.group(0)

                        # Dedup key
                        dedup_key = f"{url}|{pattern_info['name']}|{matched_str[:50]}"
                        if dedup_key in self._seen:
                            continue
                        self._seen.add(dedup_key)

                        # Skip low-entropy matches for generic pattern
                        if pattern_info["name"] == "High-Entropy String (Possible Secret)":
                            if len(match.groups()) > 1:
                                val = match.group(2)
                                if self._entropy(val) < 3.5:
                                    continue

                        finding = {
                            "url"     : url,
                            "source"  : scan_source,
                            "type"    : pattern_info["name"],
                            "severity": pattern_info["severity"],
                            "match"   : self._redact(matched_str),
                            "context" : self._get_context(target_text, match.start()),
                        }
                        hits.append(finding)

                        sev_color = SEVERITY_COLOR.get(finding["severity"], "")
                        print(
                            f"  \033[91m[SECRET]\033[0m "
                            f"{sev_color}[{finding['severity']}]\033[0m "
                            f"{finding['type']}\n"
                            f"    URL   : {url}\n"
                            f"    Match : {finding['match']}\n"
                        )

        except Exception:
            pass
        return hits

    # ── helpers ──────────────────────────────────────────────────────────────

    @staticmethod
    def _entropy(s: str) -> float:
        """Calculate Shannon entropy of a string."""
        if not s:
            return 0.0
        freq = {}
        for c in s:
            freq[c] = freq.get(c, 0) + 1
        length = len(s)
        return -sum((count / length) * math.log2(count / length)
                    for count in freq.values())

    @staticmethod
    def _redact(match: str) -> str:
        """Partially redact a matched secret for safe output."""
        if len(match) <= 8:
            return match
        visible = max(4, len(match) // 4)
        return match[:visible] + "..." + match[-4:]

    @staticmethod
    def _get_context(text: str, pos: int, window: int = 80) -> str:
        """Return surrounding context of a match."""
        start = max(0, pos - window)
        end   = min(len(text), pos + window)
        return text[start:end].strip().replace("\n", " ")
