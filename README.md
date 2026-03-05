# AutoRecon — Modular Bug Bounty Reconnaissance Framework

A professional, modular Python reconnaissance framework built for bug bounty
hunting and authorized penetration testing engagements.

---

## Features

| Module | Description |
|--------|-------------|
| **Subdomain Enumeration** | crt.sh, HackerTarget, AlienVault OTX + DNS brute force |
| **HTTP Probing** | Live host detection, title, tech fingerprint, security headers audit |
| **Endpoint Discovery** | Wayback Machine, directory fuzzing, JS endpoint extraction |
| **Secret Scanning** | 20+ credential patterns: AWS, Google, Stripe, GitHub, JWT, private keys |
| **Takeover Detection** | 20+ service fingerprints: GitHub Pages, Heroku, Netlify, S3, Azure |
| **Report Generation** | Structured JSON + professional Markdown report |

---

## Installation

```bash
git clone https://github.com/HemantChoudhary12/autorecon
cd autorecon
chmod +x autorecon.sh
./autorecon.sh --setup
```

---

## Usage

```bash
# Single domain — all modules
./autorecon.sh -d example.com

# Full aggressive scan with more threads
./autorecon.sh -d example.com --full --threads 50

# Specific modules only
./autorecon.sh -d example.com --modules subdomains,probe,secrets

# Multi-target from file
./autorecon.sh --list targets.txt --full --output ./results

# Python directly
python3 recon.py -d example.com --full
```

---

## Output Structure

```
output/
└── example_com/
    ├── subdomains.txt          # All discovered subdomains
    ├── live_hosts.txt          # Live HTTP/S hosts
    ├── live_hosts.json         # Detailed host info (tech, headers, CDN)
    ├── endpoints.txt           # Discovered endpoints with status codes
    ├── endpoints.json          # Full endpoint data
    ├── secrets.json            # All secret findings (CRITICAL → LOW)
    ├── secrets_summary.txt     # Human-readable secrets summary
    ├── takeover_candidates.txt # Subdomain takeover candidates
    ├── takeover_candidates.json
    ├── report.json             # Complete machine-readable report
    └── report.md               # Professional Markdown report
```

---

## Secret Detection Coverage

- AWS Access Key ID & Secret Access Key
- Google API Keys, OAuth Tokens, Service Account JSON
- Stripe Live/Test Keys (sk_live, sk_test, pk_live)
- GitHub Personal Access Tokens (ghp_, github_pat_, gho_)
- Slack Bot/User Tokens & Webhook URLs
- Twilio Account SID & Auth Token
- SendGrid & Mailgun API Keys
- JWT Tokens
- RSA/EC/OpenSSH Private Keys
- MongoDB, PostgreSQL, MySQL Connection Strings
- Basic Auth credentials in URLs
- Hardcoded passwords in JS/config files
- High-entropy strings (entropy ≥ 3.5)

---

## Takeover Detection Coverage

GitHub Pages · Heroku · Netlify · Vercel · AWS S3 · AWS CloudFront ·
Azure Web Apps · Shopify · Tumblr · Ghost · Fastly · Zendesk · Pantheon ·
WP Engine · Surge.sh · Unbounce · HubSpot · Strikingly · Fly.io · Render

---

## Legal Notice

> **This tool is for authorized security testing only.**
> Always obtain written permission before scanning any target.
> Unauthorized use is illegal and unethical.

---

## Project Structure

```
autorecon/
├── recon.py                  # Main entry point
├── autorecon.sh              # Bash setup & launcher
├── requirements.txt
└── modules/
    ├── __init__.py
    ├── utils.py              # Colors, printing, banner
    ├── subdomain_enum.py     # Passive + active subdomain discovery
    ├── http_prober.py        # HTTP probing & tech fingerprinting
    ├── endpoint_finder.py    # Directory fuzzing & JS endpoint extraction
    ├── secret_scanner.py     # Credential & API key detection
    ├── takeover_checker.py   # Subdomain takeover fingerprinting
    └── reporter.py           # JSON + Markdown report generation
```
