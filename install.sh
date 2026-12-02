#!/usr/bin/env bash
# Nagi installer / updater (no npm required)
#
#   curl -fsSL https://raw.githubusercontent.com/shi3z/nagi/main/install.sh | bash
#
# Run the same command again to update. Environment variables:
#   NAGI_DIR      install location        (default: ~/.nagi/app)
#   NAGI_BIN_DIR  where to put `nagi`     (default: ~/.local/bin)
#   NAGI_BRANCH   branch to install       (default: main)
#   NAGI_REPO     git repository URL      (default: https://github.com/shi3z/nagi.git)

set -euo pipefail

# Everything lives in main() so a partially downloaded script never runs
main() {
    local repo="${NAGI_REPO:-https://github.com/shi3z/nagi.git}"
    local branch="${NAGI_BRANCH:-main}"
    local dir="${NAGI_DIR:-$HOME/.nagi/app}"
    local bin_dir="${NAGI_BIN_DIR:-$HOME/.local/bin}"
    local marker="$dir/.nagi-installer"
    local tarball="${repo%.git}/archive/refs/heads/$branch.tar.gz"

    info() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
    fail() { printf '\033[1;31mError:\033[0m %s\n' "$*" >&2; exit 1; }

    # ---- 1. Get the code -------------------------------------------------
    if [ -e "$dir" ] && [ ! -f "$marker" ] && [ -n "$(ls -A "$dir" 2>/dev/null)" ]; then
        fail "$dir already exists and was not created by this installer. Remove it or set NAGI_DIR."
    fi
    mkdir -p "$dir"

    if [ -d "$dir/.git" ]; then
        info "Updating Nagi in $dir"
        git -C "$dir" fetch --quiet --depth 1 origin "$branch"
        git -C "$dir" reset --quiet --hard FETCH_HEAD
    elif command -v git >/dev/null 2>&1 && [ ! -f "$marker" ]; then
        info "Installing Nagi into $dir"
        git clone --quiet --depth 1 --branch "$branch" "$repo" "$dir"
    else
        # No git (or a previous tarball install): download the source archive
        command -v curl >/dev/null 2>&1 || fail "git or curl is required."
        info "Downloading Nagi into $dir"
        curl -fsSL "$tarball" | tar -xz --strip-components=1 -C "$dir"
    fi
    : > "$marker"

    # ---- 2. Python environment -------------------------------------------
    local venv="$dir/.venv"
    if command -v uv >/dev/null 2>&1; then
        info "Setting up Python environment (uv)"
        [ -x "$venv/bin/python" ] || uv venv --quiet "$venv"
        uv pip install --quiet --python "$venv/bin/python" -r "$dir/requirements.txt"
    else
        local python=""
        for candidate in python3 python; do
            if command -v "$candidate" >/dev/null 2>&1 &&
               "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
                python="$candidate"
                break
            fi
        done
        [ -n "$python" ] || fail "Python 3.10 or later is required."
        info "Setting up Python environment ($python)"
        if [ ! -x "$venv/bin/python" ]; then
            "$python" -m venv "$venv" ||
                fail "Could not create a virtual environment (on Debian/Ubuntu: sudo apt install python3-venv)."
        fi
        "$venv/bin/python" -m pip install --quiet --disable-pip-version-check -r "$dir/requirements.txt"
    fi

    # Optional: agent log viewer for the Log panel (needs git). Nagi works without it.
    local claudelog="claudelog @ git+https://github.com/shi3z/agent_logviewer"
    if command -v git >/dev/null 2>&1; then
        if command -v uv >/dev/null 2>&1; then
            uv pip install --quiet --python "$venv/bin/python" "$claudelog" 2>/dev/null ||
                info "Skipped the agent log viewer (claudelog); the rest of Nagi is unaffected."
        else
            "$venv/bin/python" -m pip install --quiet --disable-pip-version-check "$claudelog" 2>/dev/null ||
                info "Skipped the agent log viewer (claudelog); the rest of Nagi is unaffected."
        fi
    fi

    # ---- 3. `nagi` command -----------------------------------------------
    if [ -z "${NAGI_NO_LAUNCHER:-}" ]; then
        mkdir -p "$bin_dir"
        cat > "$bin_dir/nagi" <<LAUNCHER
#!/bin/sh
# Created by the Nagi installer (install.sh)
exec "$venv/bin/python" "$dir/main.py" "\$@"
LAUNCHER
        chmod +x "$bin_dir/nagi"
    fi

    local version
    version="$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' "$dir/package.json" | head -n 1)"
    info "Nagi $version is installed."

    if [ -z "${NAGI_NO_LAUNCHER:-}" ]; then
        echo
        echo "  Start it with:  nagi          (nagi -p 8080 for another port)"
        echo "  Update with:    the Update button in the browser, or run this installer again"
        case ":$PATH:" in
            *":$bin_dir:"*) ;;
            *)
                echo
                echo "  $bin_dir is not in your PATH. Add this to your shell profile:"
                echo "    export PATH=\"$bin_dir:\$PATH\""
                ;;
        esac
    fi
}

main "$@"
