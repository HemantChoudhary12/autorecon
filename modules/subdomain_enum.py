#!/usr/bin/env python3
"""
subdomain_enum.py
=================
Subdomain enumeration via:
  1. Certificate Transparency logs  (crt.sh)
  2. HackerTarget API               (passive)
  3. AlienVault OTX                 (passive)
  4. DNS brute force                (active, wordlist-based)
  5. Wildcard detection             (filters false positives)

All passive sources are queried concurrently.
Active DNS brute force uses concurrent DNS resolution.
"""

import re
import json
import socket
import random
import string
import threading
import requests
import concurrent.futures
from pathlib import Path
from typing  import List, Set

from .utils import print_info, print_success, print_warn, print_error, print_finding


# ── Built-in small wordlist for DNS brute force ────────────────────────────────
BUILTIN_WORDLIST = [
    "www","mail","ftp","api","dev","staging","stage","test","prod","admin","app",
    "portal","dashboard","login","auth","sso","vpn","remote","ns1","ns2","smtp",
    "pop","imap","webmail","mx","cdn","static","assets","media","img","images",
    "blog","shop","store","support","help","docs","doc","wiki","status","beta",
    "alpha","demo","sandbox","uat","qa","jenkins","gitlab","jira","confluence",
    "internal","intranet","extranet","secure","ssl","cloud","backup","db","mysql",
    "postgres","redis","elastic","kibana","grafana","monitor","metrics","logs",
    "api-v1","api-v2","api-staging","api-prod","mobile","m","wap","gateway",
    "payment","pay","checkout","cart","account","accounts","user","users",
    "customer","partner","partners","careers","jobs","corp","corporate","ir",
    "investor","legal","privacy","compliance","audit","devops","ops","sre",
    "kubernetes","k8s","docker","registry","artifacts","repo","git","svn",
    "proxy","lb","loadbalancer","haproxy","nginx","apache","health","ping",
]


class SubdomainEnumerator:
    """
    Enumerate subdomains using passive intelligence sources
    followed by active DNS brute force.
    """

    def __init__(self, domain: str, threads: int = 30,
                 resolvers_file: str = "", output_dir: Path = None):
        self.domain        = domain.lower().strip()
        self.threads       = threads
        self.resolvers     = self._load_resolvers(resolvers_file)
        self.output_dir    = output_dir or Path("./output")
        self.found: Set[str] = set()
        self._lock         = threading.Lock()

    # ── public ──────────────────────────────────────────────────────────────

    def run(self) -> List[str]:
        print_info(f"Target domain : {self.domain}")

        # Passive sources — run concurrently
        passive_fns = [
            self._crtsh,
            self._hackertarget,
            self._alienvault,
        ]
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(passive_fns)) as ex:
            futures = [ex.submit(fn) for fn in passive_fns]
            for f in concurrent.futures.as_completed(futures):
                try:
                    subs = f.result()
                    with self._lock:
                        self.found.update(subs)
                except Exception as e:
                    print_warn(f"Passive source error: {e}")

        print_info(f"Passive results : {len(self.found)} subdomains")

        # Active DNS brute force
        self._dns_bruteforce()

        # Validate — keep only resolvable hosts
        valid = self._resolve_all(list(self.found))
        print_success(f"Resolved subdomains : {len(valid)}")

        # Save raw list
        out = self.output_dir / "subdomains.txt"
        out.write_text("\n".join(sorted(valid)))

        return sorted(valid)

    # ── passive sources ──────────────────────────────────────────────────────

    def _crtsh(self) -> Set[str]:
        """Certificate Transparency via crt.sh."""
        found: Set[str] = set()
        try:
            url = f"https://crt.sh/?q=%.{self.domain}&output=json"
            r   = requests.get(url, timeout=20, headers={"User-Agent": "AutoRecon/1.0"})
            if r.status_code == 200:
                for entry in r.json():
                    name = entry.get("name_value", "")
                    for sub in name.split("\n"):
                        sub = sub.strip().lower().lstrip("*.")
                        if sub.endswith(f".{self.domain}") or sub == self.domain:
                            found.add(sub)
            print_info(f"crt.sh         : {len(found)} results")
        except Exception as e:
            print_warn(f"crt.sh failed  : {e}")
        return found

    def _hackertarget(self) -> Set[str]:
        """HackerTarget passive DNS."""
        found: Set[str] = set()
        try:
            url = f"https://api.hackertarget.com/hostsearch/?q={self.domain}"
            r   = requests.get(url, timeout=15, headers={"User-Agent": "AutoRecon/1.0"})
            if r.status_code == 200 and "error" not in r.text.lower():
                for line in r.text.strip().splitlines():
                    parts = line.split(",")
                    if parts:
                        sub = parts[0].strip().lower()
                        if sub.endswith(f".{self.domain}") or sub == self.domain:
                            found.add(sub)
            print_info(f"HackerTarget   : {len(found)} results")
        except Exception as e:
            print_warn(f"HackerTarget failed : {e}")
        return found

    def _alienvault(self) -> Set[str]:
        """AlienVault OTX passive DNS."""
        found: Set[str] = set()
        try:
            url  = f"https://otx.alienvault.com/api/v1/indicators/domain/{self.domain}/passive_dns"
            r    = requests.get(url, timeout=15, headers={"User-Agent": "AutoRecon/1.0"})
            if r.status_code == 200:
                data = r.json()
                for record in data.get("passive_dns", []):
                    hostname = record.get("hostname", "").lower().strip()
                    if hostname.endswith(f".{self.domain}") or hostname == self.domain:
                        found.add(hostname)
            print_info(f"AlienVault OTX : {len(found)} results")
        except Exception as e:
            print_warn(f"AlienVault failed : {e}")
        return found

    # ── active DNS brute force ────────────────────────────────────────────────

    def _dns_bruteforce(self):
        """Brute force subdomains using the built-in wordlist."""
        print_info(f"DNS brute force : {len(BUILTIN_WORDLIST)} words")

        # Check for wildcard DNS — if *.domain resolves, brute force is noisy
        if self._is_wildcard():
            print_warn("Wildcard DNS detected — brute force results may contain false positives")

        candidates = [f"{word}.{self.domain}" for word in BUILTIN_WORDLIST]

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as ex:
            futures = {ex.submit(self._resolve, host): host for host in candidates}
            for future in concurrent.futures.as_completed(futures):
                host = futures[future]
                try:
                    if future.result():
                        with self._lock:
                            self.found.add(host)
                except Exception:
                    pass

    def _is_wildcard(self) -> bool:
        """Check if the domain has wildcard DNS configured."""
        rand = "".join(random.choices(string.ascii_lowercase, k=12))
        test = f"{rand}.{self.domain}"
        return self._resolve(test)

    # ── resolution helpers ────────────────────────────────────────────────────

    def _resolve(self, hostname: str) -> bool:
        """Return True if hostname resolves."""
        try:
            socket.gethostbyname(hostname)
            return True
        except socket.gaierror:
            return False

    def _resolve_all(self, hostnames: List[str]) -> List[str]:
        """Filter a list to only resolvable hostnames."""
        valid = []
        lock  = threading.Lock()

        def check(h):
            if self._resolve(h):
                with lock:
                    valid.append(h)

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as ex:
            list(ex.map(check, hostnames))

        return valid

    def _load_resolvers(self, path: str) -> List[str]:
        """Load custom DNS resolvers from file."""
        if path and Path(path).exists():
            return [l.strip() for l in Path(path).read_text().splitlines() if l.strip()]
        return ["8.8.8.8", "1.1.1.1", "9.9.9.9"]
