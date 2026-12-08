#!/usr/bin/env bash
set -euo pipefail

# System installer for Passkey Gate (requires sudo on the host PC).
# Configures:
#   1. /usr/local/bin/pam-passkey-gate (with safe wrapper passing data dir & node path)
#   2. /usr/local/bin/passkey-unlock-helper + /etc/sudoers.d/passkey-gate
#   3. /etc/pam.d/sudo (using 'sufficient', backed up first, keeping password fallback)
#   4. systemd user service for passkey-gate daemon

if [ "${EUID:-$(id -u)}" -eq 0 ]; then
  echo "Run this script as your normal user (it will invoke sudo only for root steps)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
TARGET_USER="${USER}"
NODE_BIN="$(command -v node || echo "/home/divyam/.nvm/versions/node/v22.23.4/bin/node")"
DATA_DIR="${PASSKEY_GATE_DATA_DIR:-$ROOT_DIR/data}"

if [ ! -f "$ROOT_DIR/.env" ]; then
  echo "Missing $ROOT_DIR/.env — copy .env.example to .env and set PUBLIC_ORIGIN + NTFY_URL/TELEGRAM first." >&2
  exit 1
fi

echo "==> Installing user CLI symlinks into ~/.local/bin"
mkdir -p "$HOME/.local/bin"
chmod +x "$ROOT_DIR"/bin/*
ln -sf "$ROOT_DIR/bin/passkey-gate" "$HOME/.local/bin/passkey-gate"
ln -sf "$ROOT_DIR/bin/passkey-pair" "$HOME/.local/bin/passkey-pair"
ln -sf "$ROOT_DIR/bin/cli-auth-ping" "$HOME/.local/bin/cli-auth-ping"
ln -sf "$ROOT_DIR/bin/cli-auth-browser" "$HOME/.local/bin/cli-auth-browser"

echo "==> Installing systemd user service"
mkdir -p "$HOME/.config/systemd/user"
cat > "$HOME/.config/systemd/user/passkey-gate.service" <<EOF
[Unit]
Description=PC Passkey Gate Daemon
After=network-online.target

[Service]
Type=simple
WorkingDirectory=$ROOT_DIR
ExecStart=$NODE_BIN $ROOT_DIR/src/server.mjs
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
EOF

systemctl --user daemon-reload
systemctl --user enable --now passkey-gate.service

echo "==> Installing root unlock helper and PAM sudo integration (requires sudo)"
sudo loginctl enable-linger "$TARGET_USER" || true
sudo install -m 0755 "$ROOT_DIR/bin/passkey-unlock-helper" /usr/local/bin/passkey-unlock-helper

# Narrow sudoers rule allowing ONLY the single-purpose unlock helper without password
SUDOERS_TMP="$(mktemp)"
cat > "$SUDOERS_TMP" <<EOF
$TARGET_USER ALL=(root) NOPASSWD: /usr/local/bin/passkey-unlock-helper
EOF
sudo visudo -cf "$SUDOERS_TMP"
sudo install -m 0440 "$SUDOERS_TMP" /etc/sudoers.d/passkey-gate
rm -f "$SUDOERS_TMP"

# Wrapper in /usr/local/bin so pam_exec runs with exact Node binary and config path
PAM_WRAPPER_TMP="$(mktemp)"
cat > "$PAM_WRAPPER_TMP" <<EOF
#!/usr/bin/env bash
export PATH="$(dirname "$NODE_BIN"):\$PATH"
export PASSKEY_GATE_DATA_DIR="$DATA_DIR"
exec "$NODE_BIN" "$ROOT_DIR/bin/pam-passkey-gate"
EOF
sudo install -m 0755 "$PAM_WRAPPER_TMP" /usr/local/bin/pam-passkey-gate
rm -f "$PAM_WRAPPER_TMP"

# Safely prepend 'auth sufficient pam_exec.so' to /etc/pam.d/sudo if not already present
if ! grep -q "pam-passkey-gate" /etc/pam.d/sudo; then
  BACKUP="/etc/pam.d/sudo.bak.$(date +%Y%m%d_%H%M%S)"
  echo "==> Backing up /etc/pam.d/sudo to $BACKUP"
  sudo cp /etc/pam.d/sudo "$BACKUP"
  sudo python3 - <<'PY'
from pathlib import Path
p = Path("/etc/pam.d/sudo")
text = p.read_text()
line = "auth sufficient pam_exec.so stdout /usr/local/bin/pam-passkey-gate\n"
lines = text.splitlines(keepends=True)
out = []
inserted = False
for l in lines:
    if not inserted and l.strip().startswith("@include common-auth"):
        out.append(line)
        inserted = True
    out.append(l)
if not inserted:
    out.insert(0, line)
p.write_text("".join(out))
PY
  echo "==> Added pam_exec (sufficient) to /etc/pam.d/sudo. Normal password remains fallback."
else
  echo "==> /etc/pam.d/sudo already configured for pam-passkey-gate."
fi

echo ""
echo "Done! Next steps:"
echo "  1. Expose http://127.0.0.1:7443 over HTTPS at your PUBLIC_ORIGIN (Tailscale Serve or Cloudflare Tunnel)."
echo "  2. Run: passkey-pair"
echo "  3. Open the URL on your phone and register your Google/iOS Passkey."
