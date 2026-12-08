import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const PROJECT_ROOT = path.resolve(__dirname, "..");

/**
 * Parse a .env file without overwriting already-set process.env variables.
 */
export function loadDotEnv(envPath = path.join(PROJECT_ROOT, ".env")) {
  if (!fs.existsSync(envPath)) return;
  const raw = fs.readFileSync(envPath, "utf8");
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    let val = trimmed.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    if (process.env[key] === undefined) {
      process.env[key] = val;
    }
  }
}

/**
 * Load runtime configuration from environment variables and data files.
 */
export function loadConfig(overrides = {}) {
  loadDotEnv();
  const dataDir =
    overrides.dataDir ||
    process.env.PASSKEY_GATE_DATA_DIR ||
    path.join(PROJECT_ROOT, "data");

  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });

  const tokenFile = path.join(dataDir, "internal.token");
  let internalToken = overrides.internalToken || process.env.INTERNAL_TOKEN;
  if (!internalToken) {
    if (fs.existsSync(tokenFile)) {
      internalToken = fs.readFileSync(tokenFile, "utf8").trim();
    } else {
      internalToken = crypto.randomBytes(32).toString("hex");
      fs.writeFileSync(tokenFile, internalToken + "\n", { mode: 0o600 });
    }
  }

  const publicOrigin = (
    overrides.publicOrigin ||
    process.env.PUBLIC_ORIGIN ||
    ""
  ).replace(/\/+$/, "");

  let rpId = overrides.rpId || process.env.RP_ID || "";
  if (!rpId && publicOrigin) {
    try {
      rpId = new URL(publicOrigin).hostname;
    } catch {
      rpId = "";
    }
  }

  return {
    publicPort: Number(overrides.publicPort ?? process.env.PUBLIC_PORT ?? 7443),
    localPort: Number(overrides.localPort ?? process.env.LOCAL_PORT ?? 7444),
    publicHost: overrides.publicHost || process.env.PUBLIC_HOST || "127.0.0.1",
    publicOrigin,
    rpId,
    rpName: overrides.rpName || process.env.RP_NAME || "PC Passkey Gate",
    allowedUser:
      overrides.allowedUser ||
      process.env.ALLOWED_USER ||
      process.env.USER ||
      "divyam",
    dataDir,
    storePath: path.join(dataDir, "store.json"),
    tokenFile,
    internalToken,
    approvalTimeoutSec: Number(
      overrides.approvalTimeoutSec ?? process.env.APPROVAL_TIMEOUT_SEC ?? 90
    ),
    ntfyUrl: (overrides.ntfyUrl ?? process.env.NTFY_URL ?? "").replace(/\/+$/, ""),
    ntfyToken: overrides.ntfyToken ?? process.env.NTFY_TOKEN ?? "",
    telegramBotToken:
      overrides.telegramBotToken ?? process.env.TELEGRAM_BOT_TOKEN ?? "",
    telegramChatId:
      overrides.telegramChatId ?? process.env.TELEGRAM_CHAT_ID ?? "",
    unlockCommand:
      overrides.unlockCommand ??
      process.env.UNLOCK_COMMAND ??
      "sudo -n /usr/local/bin/passkey-unlock-helper",
  };
}
