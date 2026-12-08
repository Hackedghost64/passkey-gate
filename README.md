# Passkey Gate

**Approve authentication for your AI agent from your phone — no saved passwords, just Passkeys.**

Zero-dependency Node.js (>= 20) WebAuthn/FIDO2 + encrypted Web Push (VAPID) gate for:
1. **Linux `sudo` authentication** — `sudo` pings your phone; tap your fingerprint/Face ID Passkey to approve (`pam_exec` with `sufficient`, keeping your normal password as a fallback).
2. **CLI OAuth logins (`gh`, `firebase`, `gcloud`, `vercel`, etc.)** — `cli-auth-ping` pushes login links & device codes straight to your phone, with a Passkey-authenticated **Localhost OAuth Callback Relay**.
3. **Remote locked screen unlock** — tap **Unlock Screen with Passkey** in the phone app to unlock your Ubuntu desktop (`loginctl unlock-session`).

---

## Security Model (Does NOT Save Your `sudo` Password)

- **No password is ever stored or cached:** `pam-passkey-gate` verifies a single-use cryptographic **WebAuthn Passkey** signature (`userVerification: "required"`) signed by your phone's hardware/biometric key.
- **Private key never leaves your phone:** Your PC only stores the public key (`data/store.json`), VAPID keys, and a `0600` local-only Bearer token (`data/internal.token`).
- **2-digit match code & 90s expiry:** Prevents accidental/fatigue approvals.
- **Two-port isolation:** Phone-facing UI/API (`7443`) is strictly separated from the PC-only `/internal/*` API (`7444` on `127.0.0.1` with Bearer auth).
- **SSRF-safe OAuth relay:** Only relays to `http://127.0.0.1:<port>` / `http://localhost:<port>` (ports `1024–65535`) after Passkey verification.
- **Safe fallback:** `/etc/pam.d/sudo` uses `sufficient`, so if your phone is offline or you deny/timeout, `sudo` falls back to your normal password.

---

## Easy 1-Command Install

```bash
curl -fsSL https://raw.githubusercontent.com/Hackedghost64/passkey-gate/main/install.sh | bash
```

Or clone manually:
```bash
git clone https://github.com/Hackedghost64/passkey-gate.git
cd passkey-gate
./scripts/setup-anywhere.sh
```

The setup script configures:
1. **Tailscale Serve** (permanent private `https://<machine>.<tailnet>.ts.net` URL across any 4G/5G/Wi-Fi network) or **Cloudflare Quick Tunnel** (`cloudflared`).
2. `passkey-gate.service` (`systemd --user` + `loginctl enable-linger`).
3. `/etc/pam.d/sudo` (backed up first) + `/usr/local/bin/passkey-unlock-helper` via `/etc/sudoers.d/passkey-gate`.
4. Your **Installable Phone App (PWA)** — open the printed `https://...` URL on your phone, tap **Install App on Phone**, enter the pairing code, register your Google/iOS Passkey, and tap **Enable Phone Pings**.

---

## Daily Usage

- **Linux `sudo`:** Run `sudo <command>` normally — your phone pings with a 2-digit match code.
- **Unlock PC screen:** Open **Passkey Gate** on your phone → **Unlock Screen with Passkey**.
- **CLI OAuth logins:**
  ```bash
  cli-auth-ping gh auth login --web
  cli-auth-ping npx -y firebase-tools@latest login --no-localhost
  cli-auth-ping gcloud auth login --no-browser
  ```

## Tests

```bash
npm test
```
