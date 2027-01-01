#!/usr/bin/env bash
set -euo pipefail
SHIM_DIR="${PACKAGESENTINEL_SHIM_DIR:-$HOME/.local/share/packagesentinel/shims}"
mkdir -p "$SHIM_DIR"
cp "$(dirname "$0")/shims/"* "$SHIM_DIR/"
chmod +x "$SHIM_DIR/"*
date -u +%FT%TZ > "$SHIM_DIR/.installed"
echo "Shims installed to $SHIM_DIR (pip pip3 uv poetry npm pnpm yarn)"
echo "Enable protection by putting the shim dir FIRST on PATH:"
echo "  export PATH=\"$SHIM_DIR:\$PATH\""
echo "Add that line to ~/.bashrc or ~/.zshrc yourself; this script does not edit shell rc files."
echo "Verify: command -v pip   # should print $SHIM_DIR/pip"
