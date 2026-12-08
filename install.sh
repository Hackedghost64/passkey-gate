#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="${PASSKEY_GATE_DIR:-$HOME/.passkey-gate}"
REPO_URL="https://github.com/Hackedghost64/passkey-gate.git"

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js >= 20 is required. Install Node.js first." >&2
  exit 1
fi

if [ -d "$INSTALL_DIR/.git" ]; then
  echo "==> Updating existing installation in $INSTALL_DIR"
  git -C "$INSTALL_DIR" pull --ff-only
else
  echo "==> Cloning passkey-gate into $INSTALL_DIR"
  git clone "$REPO_URL" "$INSTALL_DIR"
fi

cd "$INSTALL_DIR"
exec ./scripts/setup-anywhere.sh
