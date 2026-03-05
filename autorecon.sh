#!/usr/bin/env bash
# =============================================================================
#  AutoRecon — Setup & Quick-Launch Wrapper
#  Usage: ./autorecon.sh -d example.com [options]
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$SCRIPT_DIR/.venv"
PYTHON="python3"

# ── Colors ────────────────────────────────────────────────────────────────────
RED='\033[91m'; GREEN='\033[92m'; YELLOW='\033[93m'
CYAN='\033[96m'; BOLD='\033[1m'; RESET='\033[0m'

info()    { echo -e "${CYAN}[*]${RESET} $*"; }
success() { echo -e "${GREEN}[+]${RESET} $*"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*"; }
error()   { echo -e "${RED}[✗]${RESET} $*"; exit 1; }

# ── Dependency check ──────────────────────────────────────────────────────────
check_deps() {
    info "Checking dependencies..."

    command -v python3 >/dev/null 2>&1 || error "python3 not found. Install Python 3.8+"
    command -v pip3   >/dev/null 2>&1 || error "pip3 not found."

    # Optional: check for external tools (used if available)
    for tool in subfinder amass httpx ffuf; do
        if command -v "$tool" >/dev/null 2>&1; then
            success "$tool found — will be used"
        else
            warn "$tool not found — skipping (install for better results)"
        fi
    done
}

# ── Virtual environment ───────────────────────────────────────────────────────
setup_venv() {
    if [[ ! -d "$VENV_DIR" ]]; then
        info "Creating virtual environment..."
        $PYTHON -m venv "$VENV_DIR"
        success "Virtualenv created at $VENV_DIR"
    fi

    # Activate
    # shellcheck source=/dev/null
    source "$VENV_DIR/bin/activate"

    info "Installing Python dependencies..."
    pip install -q --upgrade pip
    pip install -q -r "$SCRIPT_DIR/requirements.txt"
    success "Dependencies installed"
}

# ── Tool installation helper ──────────────────────────────────────────────────
install_tools() {
    info "Installing optional Go tools (requires Go 1.21+)..."

    if ! command -v go >/dev/null 2>&1; then
        warn "Go not found — skipping Go tool installation"
        return
    fi

    declare -A GO_TOOLS=(
        ["subfinder"]="github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
        ["httpx"]="github.com/projectdiscovery/httpx/cmd/httpx@latest"
        ["ffuf"]="github.com/ffuf/ffuf/v2@latest"
        ["nuclei"]="github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    )

    for name in "${!GO_TOOLS[@]}"; do
        if ! command -v "$name" >/dev/null 2>&1; then
            info "Installing $name..."
            go install "${GO_TOOLS[$name]}" 2>/dev/null && success "$name installed" || warn "Failed to install $name"
        else
            success "$name already installed"
        fi
    done
}

# ── Usage ─────────────────────────────────────────────────────────────────────
usage() {
    cat << EOF
${BOLD}AutoRecon — Modular Bug Bounty Recon Framework${RESET}

Usage:
  ${CYAN}./autorecon.sh -d example.com${RESET}                    # Single target, all modules
  ${CYAN}./autorecon.sh -d example.com --full${RESET}              # Full aggressive scan
  ${CYAN}./autorecon.sh --list targets.txt --full${RESET}          # Multi-target
  ${CYAN}./autorecon.sh --setup${RESET}                            # Install dependencies only
  ${CYAN}./autorecon.sh --install-tools${RESET}                    # Install Go tools

Options:
  -d, --domain DOMAIN       Single target domain
  --list FILE               File with one domain per line
  --modules MODULES         Comma-separated: subdomains,probe,endpoints,secrets,takeover
  --full                    All modules + aggressive mode
  --threads N               Thread count (default: 30)
  --timeout N               Request timeout in seconds (default: 10)
  --output DIR              Output directory (default: ./output)
  --wordlist FILE           Custom wordlist for endpoint discovery
  --setup                   Set up virtualenv and install Python deps
  --install-tools           Install optional Go tools
  --silent                  Suppress banner
  --no-color                Disable colored output
  -h, --help                Show this help

Examples:
  ${CYAN}./autorecon.sh -d tesla.com --full --threads 50${RESET}
  ${CYAN}./autorecon.sh -d api.target.com --modules subdomains,probe,secrets${RESET}
  ${CYAN}./autorecon.sh --list programs.txt --full --output ./results${RESET}

${YELLOW}⚠  Use only on authorized targets. Unauthorized scanning is illegal.${RESET}
EOF
}

# ── Main ──────────────────────────────────────────────────────────────────────
main() {
    if [[ $# -eq 0 ]]; then
        usage
        exit 0
    fi

    # Handle setup flags before anything else
    for arg in "$@"; do
        case "$arg" in
            --setup)
                check_deps
                setup_venv
                success "Setup complete. Run: ./autorecon.sh -d example.com"
                exit 0
                ;;
            --install-tools)
                install_tools
                exit 0
                ;;
            -h|--help)
                usage
                exit 0
                ;;
        esac
    done

    check_deps
    setup_venv

    info "Launching AutoRecon..."
    echo ""

    # Pass all arguments to the Python script
    python3 "$SCRIPT_DIR/recon.py" "$@"
}

main "$@"
