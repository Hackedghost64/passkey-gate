import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { relayOAuthCallback, unlockScreen } from "./actions.mjs";
import { loadConfig } from "./config.mjs";
import { sendPhonePing } from "./notify.mjs";
import { GateStore } from "./store.mjs";
import {
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "./webauthn.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_DIR = path.join(__dirname, "ui");
const UI_HTML_PATH = path.join(UI_DIR, "index.html");
const MANIFEST_PATH = path.join(UI_DIR, "manifest.webmanifest");
const ICON_PATH = path.join(UI_DIR, "icon.svg");
const SW_PATH = path.join(UI_DIR, "sw.js");

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = 1024 * 256) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error("Request body too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(new Error("Invalid JSON body"));
      }
    });
    req.on("error", reject);
  });
}

function resolveOriginAndRpId(req, config) {
  if (config.publicOrigin) {
    return {
      origin: config.publicOrigin,
      rpId: config.rpId || new URL(config.publicOrigin).hostname,
    };
  }
  const forwardedHost = req.headers["x-forwarded-host"];
  const hostHeader = String(forwardedHost || req.headers.host || "").split(",")[0].trim();
  const hostname = hostHeader.split(":")[0] || "localhost";
  const proto =
    req.headers["x-forwarded-proto"] ||
    (hostname === "localhost" || hostname === "127.0.0.1" ? "http" : "https");
  return {
    origin: `${proto}://${hostHeader || "localhost"}`,
    rpId: hostname,
  };
}

function constantTimeBearer(req, expectedToken) {
  const auth = String(req.headers.authorization || "");
  if (!auth.startsWith("Bearer ")) return false;
  const provided = auth.slice(7).trim();
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expectedToken, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function createGateServers(configOverrides = {}) {
  const config = loadConfig(configOverrides);
  const store = new GateStore(config.storePath);
  const uiHtml = fs.readFileSync(UI_HTML_PATH, "utf8");
  const manifestJson = fs.readFileSync(MANIFEST_PATH, "utf8");
  const iconSvg = fs.readFileSync(ICON_PATH, "utf8");
  const swJs = fs.readFileSync(SW_PATH, "utf8");

  const publicServer = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", "http://127.0.0.1");
      const pathname = url.pathname;
      const { origin, rpId } = resolveOriginAndRpId(req, config);

      if (
        req.method === "GET" &&
        (pathname === "/" || pathname.startsWith("/approve/"))
      ) {
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
        });
        return res.end(uiHtml);
      }

      if (req.method === "GET" && pathname === "/manifest.webmanifest") {
        res.writeHead(200, {
          "Content-Type": "application/manifest+json; charset=utf-8",
          "Cache-Control": "no-cache",
        });
        return res.end(manifestJson);
      }

      if (req.method === "GET" && pathname === "/icon.svg") {
        res.writeHead(200, {
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": "public, max-age=3600",
        });
        return res.end(iconSvg);
      }

      if (req.method === "GET" && pathname === "/sw.js") {
        res.writeHead(200, {
          "Content-Type": "application/javascript; charset=utf-8",
          "Cache-Control": "no-store",
        });
        return res.end(swJs);
      }

      if (req.method === "GET" && pathname === "/api/push/vapid-public-key") {
        return sendJson(res, 200, { publicKey: store.getVapidKeys().publicKey });
      }

      if (req.method === "GET" && pathname === "/api/status") {
        const pending = store.listPendingRequests().map((r) => ({
          id: r.id,
          kind: r.kind,
          title: r.title,
          summary: r.summary,
          matchCode: r.matchCode,
          expiresAt: r.expiresAt,
        }));
        return sendJson(res, 200, {
          paired: store.hasCredentials(),
          credentialCount: store.listCredentials().length,
          pushSubscriptionCount: store.listPushSubscriptions().length,
          credentials: store.listCredentials().map((c) => ({
            credentialId: c.credentialId,
            deviceName: c.deviceName || "Phone Passkey",
            createdAt: c.createdAt,
            lastUsedAt: c.lastUsedAt,
          })),
          rpId,
          origin,
          pending,
        });
      }

      if (req.method === "GET" && pathname.startsWith("/api/request/")) {
        const id = decodeURIComponent(pathname.slice("/api/request/".length));
        const item = store.getRequest(id);
        if (!item) return sendJson(res, 404, { error: "Request not found" });
        return sendJson(res, 200, store.publicRequestView(item));
      }

      if (req.method === "POST" && pathname === "/api/webauthn/register/options") {
        const body = await readJsonBody(req);
        if (!store.pairing || (store.pairing.expiresAt && Date.now() > store.pairing.expiresAt)) {
          return sendJson(res, 403, {
            error: "No active pairing code. Run 'passkey-pair' on your PC first.",
          });
        }
        if (!store.checkPairingCode(body.pairingCode)) {
          return sendJson(res, 403, { error: "Invalid pairing code" });
        }

        const challenge = store.issueChallenge(
          "register",
          {
            deviceName: String(body.deviceName || "My Phone").slice(0, 64),
            origin,
            rpId,
          },
          180
        );

        return sendJson(res, 200, {
          challenge,
          rp: { name: config.rpName, id: rpId },
          user: {
            id: Buffer.from(config.allowedUser, "utf8").toString("base64url"),
            name: config.allowedUser,
            displayName: `${config.allowedUser} (PC Passkey Gate)`,
          },
          pubKeyCredParams: [
            { type: "public-key", alg: -7 },
            { type: "public-key", alg: -257 },
            { type: "public-key", alg: -8 },
          ],
          timeout: 120000,
          attestation: "none",
          authenticatorSelection: {
            authenticatorAttachment: "platform",
            residentKey: "preferred",
            userVerification: "required",
          },
          excludeCredentials: store.listCredentials().map((c) => ({
            id: c.credentialId,
            type: "public-key",
            transports: c.transports || ["internal", "hybrid"],
          })),
        });
      }

      if (req.method === "POST" && pathname === "/api/webauthn/register/verify") {
        const body = await readJsonBody(req);
        if (!store.verifyAndConsumePairingCode(body.pairingCode)) {
          return sendJson(res, 403, { error: "Invalid or expired pairing code" });
        }
        const entry = store.consumeChallenge(body.challenge, "register");
        if (!entry) {
          return sendJson(res, 400, { error: "Invalid or expired registration challenge" });
        }

        const verified = verifyRegistrationResponse({
          credential: body.credential,
          expectedChallenge: body.challenge,
          expectedOrigin: entry.metadata.origin,
          expectedRpId: entry.metadata.rpId,
        });

        const saved = store.addCredential({
          ...verified,
          deviceName: entry.metadata.deviceName || "My Phone",
        });
        const pushAuthToken = store.issuePushAuthToken(300);

        return sendJson(res, 200, {
          ok: true,
          credentialId: saved.credentialId,
          deviceName: saved.deviceName,
          pushAuthToken,
        });
      }

      if (req.method === "POST" && pathname === "/api/push/subscribe") {
        const body = await readJsonBody(req);
        if (!store.consumePushAuthToken(body.pushAuthToken)) {
          return sendJson(res, 403, { error: "Invalid or expired push setup token" });
        }
        store.addPushSubscription(body.subscription);
        return sendJson(res, 200, {
          ok: true,
          pushSubscriptionCount: store.listPushSubscriptions().length,
        });
      }

      if (req.method === "POST" && pathname === "/api/webauthn/auth/options") {
        if (!store.hasCredentials()) {
          return sendJson(res, 400, {
            error: "No passkey registered yet. Pair your phone first.",
          });
        }
        const body = await readJsonBody(req);
        const action = String(body.action || "approve");
        const allowedActions = new Set([
          "approve",
          "unlock",
          "oauth-relay",
          "push-subscribe",
          "test-ping",
        ]);
        if (!allowedActions.has(action)) {
          return sendJson(res, 400, { error: "Unsupported action" });
        }

        if (action === "approve") {
          const item = store.getRequest(body.requestId);
          if (!item || item.status !== "pending") {
            return sendJson(res, 404, { error: "Pending request not found or expired" });
          }
        }

        const challenge = store.issueChallenge(
          "auth",
          {
            action,
            requestId: body.requestId || null,
            origin,
            rpId,
          },
          90
        );

        return sendJson(res, 200, {
          challenge,
          rpId,
          timeout: 90000,
          userVerification: "required",
          allowCredentials: store.listCredentials().map((c) => ({
            id: c.credentialId,
            type: "public-key",
            transports: c.transports || ["internal", "hybrid"],
          })),
        });
      }

      if (req.method === "POST" && pathname === "/api/webauthn/auth/verify") {
        const body = await readJsonBody(req);
        const entry = store.consumeChallenge(body.challenge, "auth");
        if (!entry) {
          return sendJson(res, 400, { error: "Invalid or expired challenge" });
        }

        const credId = body.credential?.id || body.credential?.rawId;
        const storedCred = store.findCredential(credId);
        if (!storedCred) {
          return sendJson(res, 403, { error: "Unknown passkey credential" });
        }

        const { newSignCount } = verifyAuthenticationResponse({
          credential: body.credential,
          storedCredential: storedCred,
          expectedChallenge: body.challenge,
          expectedOrigin: entry.metadata.origin,
          expectedRpId: entry.metadata.rpId,
        });
        store.updateSignCount(storedCred.credentialId, newSignCount);

        const action = entry.metadata.action;
        if (action === "approve") {
          const resolved = store.resolveRequest(entry.metadata.requestId, "approved", {
            credentialId: storedCred.credentialId,
            deviceName: storedCred.deviceName,
          });
          if (!resolved) {
            return sendJson(res, 409, { error: "Request already expired or resolved" });
          }
          return sendJson(res, 200, { ok: true, action, status: "approved" });
        }

        if (action === "unlock") {
          const out = await unlockScreen(config);
          return sendJson(res, 200, { ok: true, action, ...out });
        }

        if (action === "oauth-relay") {
          const relayed = await relayOAuthCallback(body.callbackUrl);
          return sendJson(res, 200, { ok: true, action, ...relayed });
        }

        if (action === "push-subscribe") {
          store.addPushSubscription(body.subscription);
          return sendJson(res, 200, {
            ok: true,
            action,
            pushSubscriptionCount: store.listPushSubscriptions().length,
          });
        }

        if (action === "test-ping") {
          const notifyResults = await sendPhonePing(config, {
            title: "PC Passkey Gate Test Ping",
            message: "Your PC can reach your phone across networks!",
            url: `${origin}/`,
            tag: "test-ping",
            store,
          });
          return sendJson(res, 200, { ok: true, action, notifyResults });
        }

        return sendJson(res, 400, { error: "Unknown action" });
      }

      if (req.method === "POST" && pathname.startsWith("/api/request/") && pathname.endsWith("/deny")) {
        const id = decodeURIComponent(
          pathname.slice("/api/request/".length, -"/deny".length)
        );
        const resolved = store.resolveRequest(id, "denied");
        if (!resolved) {
          return sendJson(res, 404, { error: "Pending request not found" });
        }
        return sendJson(res, 200, { ok: true, status: "denied" });
      }

      return sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  });

  const localServer = http.createServer(async (req, res) => {
    try {
      if (!constantTimeBearer(req, config.internalToken)) {
        return sendJson(res, 401, { error: "Unauthorized" });
      }
      const url = new URL(req.url || "/", "http://127.0.0.1");
      const pathname = url.pathname;

      if (req.method === "GET" && pathname === "/internal/health") {
        return sendJson(res, 200, {
          ok: true,
          paired: store.hasCredentials(),
          credentialCount: store.listCredentials().length,
          publicOrigin: config.publicOrigin || null,
        });
      }

      if (req.method === "POST" && pathname === "/internal/pairing-code") {
        const body = await readJsonBody(req);
        const ttlSec = body.ttlSec === undefined ? 0 : Number(body.ttlSec);
        const pairing = store.createPairingCode(ttlSec);
        return sendJson(res, 200, {
          ...pairing,
          setupUrl: config.publicOrigin ? `${config.publicOrigin}/` : null,
        });
      }

      if (req.method === "POST" && pathname === "/internal/request") {
        const body = await readJsonBody(req);
        const requirePaired = body.requirePaired !== false;
        if (requirePaired && !store.hasCredentials()) {
          return sendJson(res, 412, {
            error: "No passkey paired yet",
            status: "unpaired",
          });
        }

        const ttlSec = Number(body.ttlSec || config.approvalTimeoutSec || 90);
        const item = store.createRequest({
          kind: String(body.kind || "generic"),
          title: String(body.title || "PC Approval Needed"),
          summary: String(body.summary || ""),
          ttlSec,
          metadata: body.metadata && typeof body.metadata === "object" ? body.metadata : {},
        });

        const baseOrigin = (
          body.publicOriginOverride ||
          config.publicOrigin ||
          `http://127.0.0.1:${config.publicPort}`
        ).replace(/\/+$/, "");

        const approveUrl =
          item.kind === "oauth" && item.metadata?.oauthUrl
            ? item.metadata.oauthUrl
            : `${baseOrigin}/approve/${item.id}`;

        const pingBody =
          item.kind === "oauth"
            ? `${item.summary}\n\nOpen link to sign in on your phone, then paste localhost callback into OAuth Relay at ${baseOrigin}/`
            : `${item.summary}\n\nMatch Code: ${item.matchCode}\nExpires in ${ttlSec}s`;

        const notifyResults = await sendPhonePing(config, {
          title: item.title,
          message: pingBody,
          url: approveUrl,
          tag: `req-${item.id}`,
          priority: item.kind === "sudo" ? "urgent" : "high",
          tags: item.kind === "sudo" ? "shield,key" : "key",
          store,
        });

        if (body.wait) {
          const outcome = await store.waitForRequest(item.id);
          return sendJson(res, 200, {
            id: item.id,
            matchCode: item.matchCode,
            status: outcome.status,
            notifyResults,
          });
        }

        return sendJson(res, 200, {
          id: item.id,
          matchCode: item.matchCode,
          status: item.status,
          approveUrl,
          notifyResults,
        });
      }

      if (req.method === "GET" && pathname.startsWith("/internal/request/") && pathname.endsWith("/wait")) {
        const id = decodeURIComponent(
          pathname.slice("/internal/request/".length, -"/wait".length)
        );
        const outcome = await store.waitForRequest(id);
        return sendJson(res, 200, outcome);
      }

      return sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  });

  return { config, store, publicServer, localServer };
}

async function main() {
  const { config, publicServer, localServer } = createGateServers();

  await new Promise((resolve) =>
    publicServer.listen(config.publicPort, config.publicHost, resolve)
  );
  await new Promise((resolve) =>
    localServer.listen(config.localPort, "127.0.0.1", resolve)
  );

  console.log(
    `[passkey-gate] Phone UI/API listening on http://${config.publicHost}:${config.publicPort}`
  );
  console.log(
    `[passkey-gate] Local-only PAM/CLI API listening on http://127.0.0.1:${config.localPort}`
  );
  if (config.publicOrigin) {
    console.log(`[passkey-gate] Public Origin: ${config.publicOrigin} (RP ID: ${config.rpId})`);
  } else {
    console.warn(
      "[passkey-gate] WARNING: PUBLIC_ORIGIN is not set in .env. Set it to your static HTTPS URL (Tailscale *.ts.net or Cloudflare Tunnel) so Passkeys stay bound to one domain."
    );
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
