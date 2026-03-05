#!/usr/bin/env python3
"""
reporter.py
===========
Generate structured JSON and Markdown reports from recon results.
Markdown output is formatted for inclusion in professional bug bounty
reports or pentest engagement documentation.
"""

import json
from pathlib import Path
from datetime import datetime
from typing  import Dict, Any, List


SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH"    : "🟠",
    "MEDIUM"  : "🟡",
    "LOW"     : "🔵",
}


class Reporter:
    """Generate JSON and Markdown reports."""

    def __init__(self, results: Dict[str, Any], output_dir: Path):
        self.results    = results
        self.output_dir = output_dir
        self.domain     = results.get("domain", "unknown")
        self.timestamp  = results.get("timestamp", datetime.utcnow().isoformat())

    # ── JSON ────────────────────────────────────────────────────────────────

    def save_json(self):
        out = self.output_dir / "report.json"
        out.write_text(json.dumps(self.results, indent=2))

    # ── Markdown ─────────────────────────────────────────────────────────────

    def save_markdown(self):
        md = self._build_markdown()
        out = self.output_dir / "report.md"
        out.write_text(md)

    def _build_markdown(self) -> str:
        r   = self.results
        now = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

        lines = [
            f"# AutoRecon Report — `{self.domain}`",
            f"> Generated: {now}  |  Elapsed: {r.get('elapsed_seconds', '?')}s",
            "",
            "---",
            "",
            "## Executive Summary",
            "",
            "| Category | Count |",
            "|----------|-------|",
            f"| Subdomains Discovered | {len(r.get('subdomains', []))} |",
            f"| Live Hosts | {len(r.get('live_hosts', []))} |",
            f"| Endpoints Found | {len(r.get('endpoints', []))} |",
            f"| Secrets / Credentials | {len(r.get('secrets', []))} |",
            f"| Takeover Candidates | {len(r.get('takeovers', []))} |",
            "",
        ]

        # ── Secrets (highest priority — show first) ──────────────────────────
        secrets = r.get("secrets", [])
        if secrets:
            lines += [
                "---",
                "",
                f"## ⚠️ Exposed Secrets ({len(secrets)})",
                "",
                "> **These findings require immediate attention.**",
                "",
            ]
            for s in sorted(secrets, key=lambda x: ["CRITICAL","HIGH","MEDIUM","LOW"].index(x.get("severity","LOW"))):
                emoji = SEVERITY_EMOJI.get(s["severity"], "⚪")
                lines += [
                    f"### {emoji} {s['type']}",
                    "",
                    f"- **Severity** : `{s['severity']}`",
                    f"- **URL**      : `{s['url']}`",
                    f"- **Source**   : {s.get('source', 'body')}",
                    f"- **Match**    : `{s['match']}`",
                    f"- **Context**  : `{s.get('context', '')[:150]}`",
                    "",
                ]

        # ── Takeover candidates ───────────────────────────────────────────────
        takeovers = r.get("takeovers", [])
        if takeovers:
            lines += [
                "---",
                "",
                f"## 🎯 Subdomain Takeover Candidates ({len(takeovers)})",
                "",
                "| Status | Severity | Subdomain | CNAME | Service |",
                "|--------|----------|-----------|-------|---------|",
            ]
            for t in takeovers:
                confirmed = "✅ Confirmed" if t.get("confirmed") else "⚠️ Potential"
                emoji     = SEVERITY_EMOJI.get(t["severity"], "⚪")
                lines.append(
                    f"| {confirmed} | {emoji} {t['severity']} | "
                    f"`{t['subdomain']}` | `{t['cname']}` | {t['service']} |"
                )
            lines.append("")

        # ── Live Hosts ────────────────────────────────────────────────────────
        live_hosts = r.get("live_hosts", [])
        if live_hosts:
            lines += [
                "---",
                "",
                f"## 🌐 Live Hosts ({len(live_hosts)})",
                "",
                "| Status | URL | Title | Technologies | CDN | Missing Security Headers |",
                "|--------|-----|-------|--------------|-----|--------------------------|",
            ]
            for h in sorted(live_hosts, key=lambda x: x["status"]):
                tech    = ", ".join(h.get("tech", [])) or "—"
                cdn     = h.get("cdn", "") or "—"
                missing = len(h.get("missing_sec_headers", []))
                lines.append(
                    f"| `{h['status']}` | {h['url']} | {h.get('title','')[:40]} | "
                    f"{tech} | {cdn} | {missing} missing |"
                )
            lines.append("")

        # ── Interesting Endpoints ────────────────────────────────────────────
        endpoints = r.get("endpoints", [])
        if endpoints:
            # Highlight sensitive categories
            priority_cats = {"sensitive_files", "api_schemas", "cloud_metadata",
                             "admin_panels", "debug_dev"}
            priority_eps  = [e for e in endpoints if e.get("category") in priority_cats]
            other_eps     = [e for e in endpoints if e.get("category") not in priority_cats]

            lines += [
                "---",
                "",
                f"## 📁 Endpoints Discovered ({len(endpoints)})",
                "",
            ]

            if priority_eps:
                lines += [
                    f"### ⚠️ High-Interest Endpoints ({len(priority_eps)})",
                    "",
                    "| Status | URL | Category | Size |",
                    "|--------|-----|----------|------|",
                ]
                for e in sorted(priority_eps, key=lambda x: x["status"]):
                    lines.append(
                        f"| `{e['status']}` | {e['url']} | "
                        f"`{e['category']}` | {e['size']}b |"
                    )
                lines.append("")

            if other_eps:
                lines += [
                    f"### Other Endpoints ({len(other_eps)})",
                    "",
                    "| Status | URL | Category |",
                    "|--------|-----|----------|",
                ]
                for e in other_eps[:50]:  # Cap at 50 for readability
                    lines.append(
                        f"| `{e['status']}` | {e['url']} | `{e['category']}` |"
                    )
                if len(other_eps) > 50:
                    lines.append(f"| ... | *{len(other_eps)-50} more in report.json* | — |")
                lines.append("")

        # ── Subdomains ────────────────────────────────────────────────────────
        subdomains = r.get("subdomains", [])
        if subdomains:
            lines += [
                "---",
                "",
                f"## 🔍 Subdomains ({len(subdomains)})",
                "",
                "```",
            ]
            lines += sorted(subdomains)
            lines += ["```", ""]

        # ── Footer ────────────────────────────────────────────────────────────
        lines += [
            "---",
            "",
            "*Generated by AutoRecon v1.0 — For authorized security testing only.*",
            "",
        ]

        return "\n".join(lines)
