#!/usr/bin/env bash
set -euo pipefail

# One-shot host setup for cross-network PC <-> Phone authentication:
#   - Sets up Tailscale Serve (permanent private HTTPS *.ts.net URL, works on any 4G/5G/Wi-Fi)
#     OR Cloudflare Tunnel (using already-installed cloudflared)
#   - Writes PUBLIC_ORIGIN to .env
#   - Runs install-system.sh (systemd daemon, PAM sudo, remote screen unlock)
#   - Generates the phone pairing code

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
ENV_FILE="$ROOT_DIR/.env"

if [ ! -f "$ENV_FILE" ]; then
  cp "$ROOT_DIR/.env.example" "$ENV_FILE"
fi

echo "Choose how your phone will reach your PC across networks:"
echo "  1) Tailscale Serve (Recommended - permanent private HTTPS URL, no public exposure)"
echo "  2) Cloudflare Quick Tunnel (Instant test URL via cloudflared; changes on restart)"
read -r -p "Select [1/2] (default 1): " CHOICE
CHOICE="${CHOICE:-1}"

if [ "$CHOICE" = "1" ]; then
  if ! command -v tailscale >/dev/null 2>&1; then
    echo "==> Installing Tailscale..."
    curl -fsSL https://tailscale.com/install.sh | sh
  fi

  if ! tailscale status >/dev/null 2>&1; then
    echo "==> Sign in to Tailscale (open the link below on your phone or PC):"
    sudo tailscale up
  fi

  DNS_NAME="$(tailscale status --json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["Self"]["DNSName"].rstrip("."))')"
  if [ -z "$DNS_NAME" ]; then
    echo "Could not detect Tailscale DNSName. Enable MagicDNS & HTTPS in Tailscale admin console." >&2
    exit 1
  fi

  ORIGIN="https://${DNS_NAME}"
  echo "==> Enabling Tailscale Serve HTTPS -> http://127.0.0.1:7443 ($ORIGIN)"
  echo "    (If Tailscale asks to enable HTTPS Certificates, open the link it prints in https://login.tailscale.com/admin/dns and press Enter.)"
  sudo tailscale serve --bg http://127.0.0.1:7443

  python3 - "$ENV_FILE" "$ORIGIN" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
origin = sys.argv[2]
lines = p.read_text().splitlines()
out = []
found = False
for l in lines:
    if l.startswith("PUBLIC_ORIGIN="):
        out.append(f"PUBLIC_ORIGIN={origin}")
        found = True
    else:
        out.append(l)
if not found:
    out.append(f"PUBLIC_ORIGIN={origin}")
p.write_text("\n".join(out) + "\n")
PY

  "$SCRIPT_DIR/install-system.sh"
  systemctl --user restart passkey-gate.service

  for _ in $(seq 1 20); do
    if curl -s http://127.0.0.1:7443/api/status >/dev/null 2>&1; then break; fi
    sleep 0.25
  done

  echo ""
  echo "=========================================================="
  echo "1. Install the Tailscale app on your phone & sign in with the same account."
  echo "2. Open this URL on your phone browser: $ORIGIN"
  echo "3. Tap 'Install App on Phone' (or Share -> Add to Home Screen on iPhone)."
  echo "4. Enter this pairing code, save Passkey, and tap 'Enable Phone Pings':"
  "$ROOT_DIR/bin/passkey-pair"
  echo "=========================================================="

  if command -v /home/divyam/platform-tools/adb >/dev/null 2>&1 && /home/divyam/platform-tools/adb get-state >/dev/null 2>&1; then
    echo "==> Opening $ORIGIN in Chrome on your connected phone..."
    /home/divyam/platform-tools/adb shell am start -a android.intent.action.VIEW -d "$ORIGIN" com.android.chrome >/dev/null 2>&1 || true
  fi
else
  CLOUDFLARED_BIN="$(command -v cloudflared || echo "$HOME/.local/bin/cloudflared")"
  if [ ! -x "$CLOUDFLARED_BIN" ]; then
    echo "cloudflared not found." >&2
    exit 1
  fi

  "$SCRIPT_DIR/install-system.sh"

  LOG_FILE="/tmp/passkey-cloudflared.log"
  rm -f "$LOG_FILE"
  nohup "$CLOUDFLARED_BIN" tunnel --url http://127.0.0.1:7443 >"$LOG_FILE" 2>&1 &
  echo "==> Waiting for Cloudflare quick-tunnel URL..."
  ORIGIN=""
  for _ in $(seq 1 30); do
    ORIGIN="$(grep -oE 'https://[a-zA-Z0-9-]+\.trycloudflare\.com' "$LOG_FILE" | head -n 1 || true)"
    if [ -n "$ORIGIN" ]; then break; fi
    sleep 1
  done
  if [ -z "$ORIGIN" ]; then
    echo "Timed out waiting for trycloudflare.com URL. Check $LOG_FILE" >&2
    exit 1
  fi

  python3 - "$ENV_FILE" "$ORIGIN" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
origin = sys.argv[2]
lines = p.read_text().splitlines()
out = []
found = False
for l in lines:
    if l.startswith("PUBLIC_ORIGIN="):
        out.append(f"PUBLIC_ORIGIN={origin}")
        found = True
    else:
        out.append(l)
if not found:
    out.append(f"PUBLIC_ORIGIN={origin}")
p.write_text("\n".join(out) + "\n")
PY
  systemctl --user restart passkey-gate.service

  echo ""
  echo "=========================================================="
  echo "Open on your phone (no VPN needed): $ORIGIN"
  echo "NOTE: trycloudflare.com URLs change if rebooted; for permanent Passkeys, switch to Tailscale (option 1) or a named Cloudflare Tunnel."
  "$ROOT_DIR/bin/passkey-pair"
  echo "=========================================================="
fi
