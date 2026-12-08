import crypto from "node:crypto";
import fs from "node:fs";
import { generateVapidKeys } from "./webpush.mjs";

/**
 * Persistent credential + Web Push store + in-memory single-use challenges & approval requests.
 */
export class GateStore {
  constructor(storePath) {
    this.storePath = storePath;
    this.data = this.#load();
    this.challenges = new Map(); // challenge -> { type, requestId, expiresAt }
    this.requests = new Map(); // requestId -> request object
    this.pairing = null; // { codeHash, expiresAt }
    this.pushTokens = new Map(); // token -> expiresAt
  }

  #load() {
    if (!fs.existsSync(this.storePath)) {
      const initial = {
        credentials: [],
        pushSubscriptions: [],
        vapidKeys: generateVapidKeys(),
      };
      return initial;
    }
    try {
      const parsed = JSON.parse(fs.readFileSync(this.storePath, "utf8"));
      return {
        credentials: Array.isArray(parsed.credentials) ? parsed.credentials : [],
        pushSubscriptions: Array.isArray(parsed.pushSubscriptions)
          ? parsed.pushSubscriptions
          : [],
        vapidKeys: parsed.vapidKeys?.privateKeyJwk
          ? parsed.vapidKeys
          : generateVapidKeys(),
      };
    } catch {
      return {
        credentials: [],
        pushSubscriptions: [],
        vapidKeys: generateVapidKeys(),
      };
    }
  }

  #save() {
    const tmp = `${this.storePath}.tmp`;
    fs.writeFileSync(
      tmp,
      JSON.stringify(
        {
          credentials: this.data.credentials,
          pushSubscriptions: this.data.pushSubscriptions,
          vapidKeys: this.data.vapidKeys,
        },
        null,
        2
      ),
      { mode: 0o600 }
    );
    fs.renameSync(tmp, this.storePath);
  }

  getVapidKeys() {
    if (!this.data.vapidKeys?.privateKeyJwk) {
      this.data.vapidKeys = generateVapidKeys();
      this.#save();
    }
    return this.data.vapidKeys;
  }

  listPushSubscriptions() {
    return this.data.pushSubscriptions;
  }

  addPushSubscription(sub) {
    if (!sub?.endpoint || !sub?.keys?.p256dh || !sub?.keys?.auth) {
      throw new Error("Invalid Web Push subscription");
    }
    const idx = this.data.pushSubscriptions.findIndex(
      (s) => s.endpoint === sub.endpoint
    );
    const entry = {
      endpoint: sub.endpoint,
      keys: {
        p256dh: sub.keys.p256dh,
        auth: sub.keys.auth,
      },
      createdAt: new Date().toISOString(),
    };
    if (idx >= 0) {
      this.data.pushSubscriptions[idx] = entry;
    } else {
      this.data.pushSubscriptions.push(entry);
    }
    this.#save();
    return entry;
  }

  removePushSubscription(endpoint) {
    const before = this.data.pushSubscriptions.length;
    this.data.pushSubscriptions = this.data.pushSubscriptions.filter(
      (s) => s.endpoint !== endpoint
    );
    if (this.data.pushSubscriptions.length !== before) {
      this.#save();
    }
  }

  issuePushAuthToken(ttlSec = 300) {
    const token = crypto.randomBytes(24).toString("base64url");
    this.pushTokens.set(token, Date.now() + ttlSec * 1000);
    return token;
  }

  consumePushAuthToken(token) {
    const exp = this.pushTokens.get(token);
    if (!exp) return false;
    this.pushTokens.delete(token);
    return Date.now() <= exp;
  }

  listCredentials() {
    return this.data.credentials;
  }

  hasCredentials() {
    return this.data.credentials.length > 0;
  }

  findCredential(credentialId) {
    return this.data.credentials.find((c) => c.credentialId === credentialId);
  }

  addCredential(cred) {
    const existingIdx = this.data.credentials.findIndex(
      (c) => c.credentialId === cred.credentialId
    );
    const record = {
      ...cred,
      createdAt: new Date().toISOString(),
      lastUsedAt: null,
    };
    if (existingIdx >= 0) {
      this.data.credentials[existingIdx] = record;
    } else {
      this.data.credentials.push(record);
    }
    this.#save();
    return record;
  }

  updateSignCount(credentialId, newSignCount) {
    const cred = this.findCredential(credentialId);
    if (!cred) return;
    cred.signCount = newSignCount;
    cred.lastUsedAt = new Date().toISOString();
    this.#save();
  }

  deleteCredential(credentialId) {
    const before = this.data.credentials.length;
    this.data.credentials = this.data.credentials.filter(
      (c) => c.credentialId !== credentialId
    );
    if (this.data.credentials.length !== before) {
      this.#save();
      return true;
    }
    return false;
  }

  createPairingCode(ttlSec = 0) {
    // 8-char alphanumeric unambiguous code; ttlSec <= 0 means valid until used (with attempt cap)
    const alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    const bytes = crypto.randomBytes(8);
    let code = "";
    for (let i = 0; i < 8; i++) {
      code += alphabet[bytes[i] % alphabet.length];
    }
    const codeHash = crypto.createHash("sha256").update(code).digest();
    this.pairing = {
      codeHash,
      expiresAt: ttlSec > 0 ? Date.now() + ttlSec * 1000 : null,
      failedAttempts: 0,
    };
    return { code, expiresAt: this.pairing.expiresAt };
  }

  checkPairingCode(code) {
    if (!this.pairing) return false;
    if (this.pairing.expiresAt && Date.now() > this.pairing.expiresAt) {
      this.pairing = null;
      return false;
    }
    const candidate = crypto
      .createHash("sha256")
      .update(String(code || "").trim().toUpperCase())
      .digest();
    const ok = crypto.timingSafeEqual(this.pairing.codeHash, candidate);
    if (!ok) {
      this.pairing.failedAttempts += 1;
      if (this.pairing.failedAttempts >= 10) {
        this.pairing = null;
      }
    }
    return ok;
  }

  verifyAndConsumePairingCode(code) {
    const ok = this.checkPairingCode(code);
    if (ok) {
      this.pairing = null;
    }
    return ok;
  }

  issueChallenge(type, metadata = {}, ttlSec = 90) {
    this.#pruneExpired();
    const challenge = crypto.randomBytes(32).toString("base64url");
    this.challenges.set(challenge, {
      type,
      metadata,
      expiresAt: Date.now() + ttlSec * 1000,
    });
    return challenge;
  }

  consumeChallenge(challenge, expectedType) {
    this.#pruneExpired();
    const entry = this.challenges.get(challenge);
    if (!entry) return null;
    this.challenges.delete(challenge);
    if (Date.now() > entry.expiresAt) return null;
    if (expectedType && entry.type !== expectedType) return null;
    return entry;
  }

  createRequest({ kind, title, summary, ttlSec = 90, metadata = {} }) {
    this.#pruneExpired();
    const id = crypto.randomBytes(12).toString("base64url");
    const matchCode = String(crypto.randomInt(10, 100)); // 2-digit anti-fatigue match code
    const req = {
      id,
      kind,
      title,
      summary,
      matchCode,
      metadata,
      status: "pending", // pending | approved | denied | expired
      createdAt: Date.now(),
      expiresAt: Date.now() + ttlSec * 1000,
      resolvedAt: null,
      waiters: [],
    };
    this.requests.set(id, req);
    return req;
  }

  getRequest(id) {
    this.#pruneExpired();
    return this.requests.get(id) || null;
  }

  listPendingRequests() {
    this.#pruneExpired();
    const out = [];
    for (const req of this.requests.values()) {
      if (req.status === "pending") {
        out.push(this.publicRequestView(req));
      }
    }
    return out;
  }

  publicRequestView(req) {
    return {
      id: req.id,
      kind: req.kind,
      title: req.title,
      summary: req.summary,
      matchCode: req.matchCode,
      status: req.status,
      createdAt: req.createdAt,
      expiresAt: req.expiresAt,
      oauthUrl: req.metadata?.oauthUrl || null,
    };
  }

  resolveRequest(id, status, extra = {}) {
    const req = this.requests.get(id);
    if (!req || req.status !== "pending") return null;
    if (Date.now() > req.expiresAt) {
      req.status = "expired";
      req.resolvedAt = Date.now();
      this.#flushWaiters(req);
      return null;
    }
    req.status = status;
    req.resolvedAt = Date.now();
    req.result = extra;
    this.#flushWaiters(req);
    return req;
  }

  waitForRequest(id) {
    const req = this.getRequest(id);
    if (!req) return Promise.resolve({ status: "not_found" });
    if (req.status !== "pending") return Promise.resolve({ status: req.status, result: req.result });

    return new Promise((resolve) => {
      const remaining = Math.max(0, req.expiresAt - Date.now());
      const timer = setTimeout(() => {
        if (req.status === "pending") {
          req.status = "expired";
          req.resolvedAt = Date.now();
        }
        resolve({ status: req.status, result: req.result });
      }, remaining + 50);

      req.waiters.push((resolved) => {
        clearTimeout(timer);
        resolve(resolved);
      });
    });
  }

  #flushWaiters(req) {
    const payload = { status: req.status, result: req.result };
    while (req.waiters.length > 0) {
      const fn = req.waiters.shift();
      fn(payload);
    }
  }

  #pruneExpired() {
    const now = Date.now();
    for (const [k, v] of this.challenges.entries()) {
      if (now > v.expiresAt) this.challenges.delete(k);
    }
    for (const [id, req] of this.requests.entries()) {
      if (req.status === "pending" && now > req.expiresAt) {
        req.status = "expired";
        req.resolvedAt = now;
        this.#flushWaiters(req);
      } else if (req.status !== "pending" && now - (req.resolvedAt || req.createdAt) > 600_000) {
        this.requests.delete(id);
      }
    }
  }
}
