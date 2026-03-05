#!/usr/bin/env python3
"""
utils.py — Shared utilities: terminal colors, print helpers, banner.
"""

import sys
import os
from datetime import datetime


class Colors:
    """ANSI terminal color codes."""
    _enabled = True

    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    GRAY    = "\033[90m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RESET   = "\033[0m"

    @classmethod
    def disable(cls):
        cls._enabled = False
        for attr in ["RED","GREEN","YELLOW","BLUE","MAGENTA","CYAN","WHITE","GRAY","BOLD","DIM","RESET"]:
            setattr(cls, attr, "")


def _ts() -> str:
    return datetime.now().strftime("%H:%M:%S")


def print_info(msg: str):
    print(f"  {Colors.CYAN}[*]{Colors.RESET} {msg}")

def print_success(msg: str):
    print(f"  {Colors.GREEN}[+]{Colors.RESET} {Colors.GREEN}{msg}{Colors.RESET}")

def print_warn(msg: str):
    print(f"  {Colors.YELLOW}[!]{Colors.RESET} {Colors.YELLOW}{msg}{Colors.RESET}")

def print_error(msg: str):
    print(f"  {Colors.RED}[✗]{Colors.RESET} {Colors.RED}{msg}{Colors.RESET}")

def print_finding(label: str, value: str):
    print(f"  {Colors.MAGENTA}[FIND]{Colors.RESET} {Colors.BOLD}{label}{Colors.RESET}: {Colors.YELLOW}{value}{Colors.RESET}")

def print_section(title: str):
    width = 60
    line  = "─" * width
    print(f"\n{Colors.BLUE}{Colors.BOLD}  ┌{line}┐")
    pad = (width - len(title) - 2) // 2
    print(f"  │{' ' * pad} {title} {' ' * (width - pad - len(title) - 1)}│")
    print(f"  └{line}┘{Colors.RESET}\n")


def banner():
    art = r"""
  ╔═══════════════════════════════════════════════════════╗
  ║                                                       ║
  ║    █████╗ ██╗   ██╗████████╗ ██████╗ ██████╗         ║
  ║   ██╔══██╗██║   ██║╚══██╔══╝██╔═══██╗██╔══██╗        ║
  ║   ███████║██║   ██║   ██║   ██║   ██║██████╔╝        ║
  ║   ██╔══██║██║   ██║   ██║   ██║   ██║██╔══██╗        ║
  ║   ██║  ██║╚██████╔╝   ██║   ╚██████╔╝██║  ██║        ║
  ║   ╚═╝  ╚═╝ ╚═════╝    ╚═╝    ╚═════╝ ╚═╝  ╚═╝        ║
  ║                                                       ║
  ║      ██████╗ ███████╗ ██████╗ ██████╗ ███╗  ██╗      ║
  ║      ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗ ██║      ║
  ║      ██████╔╝█████╗  ██║     ██║   ██║██╔██╗██║      ║
  ║      ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚████║      ║
  ║      ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚███║      ║
  ║      ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚══╝      ║
  ║                                                       ║
  ║   Modular Bug Bounty Reconnaissance Framework v1.0    ║
  ║   Subdomains · HTTP Probe · Endpoints · Secrets       ║
  ║   USE ONLY ON AUTHORIZED TARGETS                      ║
  ╚═══════════════════════════════════════════════════════╝
"""
    print(f"{Colors.CYAN}{Colors.BOLD}{art}{Colors.RESET}")
    print(f"  {Colors.GRAY}Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}{Colors.RESET}\n")
