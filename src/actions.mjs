import { execFile } from "node:child_process";

/**
 * Execute the configured screen-unlock command after WebAuthn verification.
 */
export function unlockScreen(config) {
  return new Promise((resolve, reject) => {
    const parts = String(config.unlockCommand || "").trim().split(/\s+/);
    if (!parts[0]) {
      return reject(new Error("UNLOCK_COMMAND is not configured"));
    }
    execFile(parts[0], parts.slice(1), { timeout: 10_000 }, (err, stdout, stderr) => {
      if (err) {
        return reject(
          new Error(
            `Unlock failed (${err.message}): ${(stderr || stdout || "").trim()}`
          )
        );
      }
      resolve({ stdout: stdout.trim(), stderr: stderr.trim() });
    });
  });
}

/**
 * Validate and forward a localhost OAuth callback URL to the waiting CLI on this PC.
 * Strictly allows ONLY http://127.0.0.1:<port>/... or http://localhost:<port>/... (port >= 1024)
 * to prevent SSRF.
 */
export function validateLocalOAuthCallback(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || "").trim());
  } catch {
    throw new Error("Invalid callback URL");
  }

  if (parsed.protocol !== "http:") {
    throw new Error("Callback URL must use http://");
  }
  if (parsed.hostname !== "localhost" && parsed.hostname !== "127.0.0.1") {
    throw new Error("Callback URL host must be localhost or 127.0.0.1");
  }
  const port = Number(parsed.port);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new Error("Callback URL must specify an unprivileged port (1024-65535)");
  }

  // Normalize to 127.0.0.1 so Node doesn't fail on IPv6 ::1 vs IPv4 127.0.0.1 mismatch
  parsed.hostname = "127.0.0.1";
  return parsed;
}

export async function relayOAuthCallback(rawUrl, fetchImpl = fetch) {
  const target = validateLocalOAuthCallback(rawUrl);
  const res = await fetchImpl(target.toString(), {
    method: "GET",
    redirect: "manual",
  });
  const body = await res.text();
  return {
    status: res.status,
    target: target.toString(),
    preview: body.slice(0, 300),
  };
}
