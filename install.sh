#!/usr/bin/env bash
#
# AirStrike installer
# Creates a symlink for the 'airstrike' command pointing to this clone's
# entry-point script, so `airstrike` works from any directory.
#
# The user chooses the install location (~/.local/bin or /usr/local/bin).
# Exactly ONE link is kept: any AirStrike link belonging to this clone in
# other locations is removed automatically.
#
# Usage:
#   ./install.sh                 # interactive install (venv + deps + single link)
#   ./install.sh --user          # install to ~/.local/bin (no sudo)
#   sudo ./install.sh --system   # install to /usr/local/bin
#   sudo ./install.sh --uninstall  # remove the link(s)
#   ./install.sh --help
#
# Works from any clone location: the installer resolves its own real path,
# so the symlink always points at the clone it was run from. Re-run it after
# moving or re-cloning the repository to update the link.

set -euo pipefail

# Resolve the directory this script lives in (follows symlinks), so the
# installer works no matter where the repo was cloned.
SCRIPT_SOURCE="${BASH_SOURCE[0]:-$0}"
while [ -L "$SCRIPT_SOURCE" ]; do
    SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_SOURCE")" && pwd)"
    SCRIPT_SOURCE="$(readlink "$SCRIPT_SOURCE")"
    [[ $SCRIPT_SOURCE != /* ]] && SCRIPT_SOURCE="$SCRIPT_DIR/$SCRIPT_SOURCE"
done
REPO_DIR="$(cd "$(dirname "$SCRIPT_SOURCE")" && pwd)"

VENV_DIR="$REPO_DIR/venv"
ENTRY_SCRIPT="$VENV_DIR/bin/airstrike"

# Resolve the real (invoking) user's home even when run under sudo.
if [ -n "${SUDO_USER:-}" ]; then
    REAL_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
else
    REAL_HOME="$HOME"
fi

# Known install locations; exactly one will hold the link.
USER_PATH="$REAL_HOME/.local/bin/airstrike"
SYSTEM_PATH="/usr/local/bin/airstrike"
ALL_PATHS=("$USER_PATH" "$SYSTEM_PATH" "/usr/bin/airstrike" "/usr/local/sbin/airstrike")

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'

info()  { echo -e "${CYAN}[*]${NC} $1"; }
ok()    { echo -e "${GREEN}[+]${NC} $1"; }
warn()  { echo -e "${YELLOW}[!]${NC} $1"; }
die()   { echo -e "${RED}[x]${NC} $1" >&2; exit 1; }

# Returns 0 if the path is an AirStrike link/wrapper that belongs to this
# clone — safe to delete.
is_our_link() {
    local path="$1"
    [ -e "$path" ] || [ -L "$path" ] || return 1
    if [ -L "$path" ]; then
        local target
        target="$(readlink -f "$path" 2>/dev/null || true)"
        [ -n "$target" ] && [[ "$target" == "$REPO_DIR"/* ]] && return 0
        return 1
    fi
    # Regular file (wrapper script): ours if it references this clone
    [ -f "$path" ] && grep -qs "$REPO_DIR" "$path" 2>/dev/null && return 0
    return 1
}

# Remove a link belonging to this clone; warns instead of failing without root.
remove_our_link() {
    local path="$1"
    [ -e "$path" ] || [ -L "$path" ] || return 0
    if ! is_our_link "$path"; then
        warn "$path exists but does not belong to this clone — leaving it alone."
        return 0
    fi
    if rm -f "$path" 2>/dev/null; then
        ok "Removed old link $path"
    else
        warn "Could not remove $path (need root). Run: sudo rm -f $path"
    fi
}

# --- Parse flags -------------------------------------------------------------
MODE="ask"
case "${1:-}" in
    --uninstall|-u)
        removed=0
        for path in "${ALL_PATHS[@]}"; do
            if [ -e "$path" ] || [ -L "$path" ]; then
                if is_our_link "$path"; then
                    rm -f "$path" 2>/dev/null && { ok "Removed $path"; removed=1; } \
                        || warn "Could not remove $path (need root). Run: sudo rm -f $path"
                else
                    warn "$path exists but does not belong to this clone — leaving it alone."
                fi
            fi
        done
        [ "$removed" = 1 ] && ok "AirStrike uninstalled. The clone at $REPO_DIR was left untouched." \
            || warn "No AirStrike links belonging to this clone were found."
        exit 0
        ;;
    --user)
        MODE="user"
        ;;
    --system)
        MODE="system"
        ;;
    --help|-h)
        cat <<EOF
Usage: ./install.sh [OPTION]

Installs the 'airstrike' command as a symlink pointing to this clone.
Exactly ONE link is kept: any AirStrike link belonging to this clone in
other locations is removed automatically.

Options:
    --user           Install to ~/.local/bin (no sudo required)
    --system         Install to /usr/local/bin (requires sudo)
    --uninstall, -u  Remove the link(s) and exit
    --help, -h       Show this help

Run without options to be prompted for the install location.
EOF
        exit 0
        ;;
    *)
        MODE="ask"
        ;;
esac

# --- Choose install location -------------------------------------------------
if [ "$MODE" = "ask" ]; then
    echo ""
    echo -e "${CYAN}AirStrike installer${NC}"
    echo -e "Clone location : $REPO_DIR"
    echo ""
    echo "Where would you like to install the 'airstrike' command?"
    echo "  1) ~/.local/bin  (no sudo required, user-only)"
    echo "  2) /usr/local/bin (system-wide, requires sudo)"
    echo ""
    while true; do
        read -rp "Choose [1/2]: " choice
        case "$choice" in
            1) MODE="user"; break ;;
            2) MODE="system"; break ;;
            *) warn "Please enter 1 or 2" ;;
        esac
    done
    echo ""
fi

if [ "$MODE" = "user" ]; then
    INSTALL_PATH="$USER_PATH"
    NEED_ROOT=false
else
    INSTALL_PATH="$SYSTEM_PATH"
    NEED_ROOT=true
fi

# --- Preflight ---------------------------------------------------------------
if [ "$NEED_ROOT" = true ] && [ "$(id -u)" -ne 0 ]; then
    die "Root privileges required to write to /usr/local/bin. Run with: sudo $0"
fi

command -v python3 >/dev/null 2>&1 || die "python3 not found. Install Python 3.10+ first."
PY_VERSION_OK=$(python3 -c 'import sys; print(1 if sys.version_info >= (3, 10) else 0)')
[ "$PY_VERSION_OK" = "1" ] || die "Python 3.10+ required (found $(python3 -V 2>&1))."

echo ""
echo -e "${CYAN}AirStrike installer${NC}"
echo -e "Clone location : $REPO_DIR"
echo -e "Install target : $INSTALL_PATH (any other AirStrike links will be removed)"
echo ""

# --- Clean up any previous links in other locations ---------------------------
for path in "${ALL_PATHS[@]}"; do
    [ "$path" = "$INSTALL_PATH" ] && continue
    remove_our_link "$path"
done

# Ensure target directory exists
mkdir -p "$(dirname "$INSTALL_PATH")"

# --- Virtual environment -----------------------------------------------------
if [ ! -x "$VENV_DIR/bin/python" ]; then
    info "Creating virtual environment at $VENV_DIR ..."
    python3 -m venv "$VENV_DIR" || die "Failed to create venv. Install python3-venv and retry."
else
    ok "Virtual environment already exists"
fi

# --- Dependencies ------------------------------------------------------------
info "Installing package + dependencies (editable) ..."
"$VENV_DIR/bin/pip" install --upgrade pip >/dev/null 2>&1 || true
"$VENV_DIR/bin/pip" install -e "$REPO_DIR" || die "pip install failed."

# --- Symlink -----------------------------------------------------------------
# Resolve the real path of the entry script so the symlink is stable even if
# the repo itself is reached through a symlinked directory.
REAL_ENTRY="$(readlink -f "$ENTRY_SCRIPT")"

# Replace an existing non-symlink file only if it belongs to this clone.
if [ -e "$INSTALL_PATH" ] && [ ! -L "$INSTALL_PATH" ]; then
    if is_our_link "$INSTALL_PATH"; then
        rm -f "$INSTALL_PATH"
        warn "Replaced old wrapper at $INSTALL_PATH (it pointed to this clone)"
    else
        warn "$INSTALL_PATH exists and is not an AirStrike link — refusing to overwrite."
        die "Remove it manually if you want AirStrike to take over that path."
    fi
fi

ln -sfn "$REAL_ENTRY" "$INSTALL_PATH"
ok "Linked $INSTALL_PATH -> $REAL_ENTRY"

# --- Verify ------------------------------------------------------------------
if "$INSTALL_PATH" --help >/dev/null 2>&1 || "$INSTALL_PATH" --version >/dev/null 2>&1; then
    ok "Verification passed: 'airstrike' is on PATH."
else
    warn "Link created, but a self-test did not run cleanly. Try: airstrike --help"
fi

echo ""
if [ "$MODE" = "user" ]; then
    ok "Done. Run it with:  airstrike"
    info "Note: ~/.local/bin must be in your PATH. If 'airstrike' is not found, add:"
    info "  export PATH=\"\$HOME/.local/bin:\$PATH\""
    info "to your ~/.bashrc or ~/.zshrc"
else
    ok "Done. Run it with:  sudo airstrike"
fi
warn "If you move or re-clone this repository, re-run: $0"
