import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { validateLocalOAuthCallback } from "../src/actions.mjs";
import { createGateServers } from "../src/server.mjs";
import { GateStore } from "../src/store.mjs";
import {
  createVapidAuthHeader,
  encryptWebPushPayload,
  generateVapidKeys,
} from "../src/webpush.mjs";

// Minimal CBOR encoder for test simulation of a real FIDO2/Passkey authenticator
function encodeCbor(val) {
  if (typeof val === "number") {
    if (val >= 0) {
      if (val < 24) return Buffer.from([val]);
      if (val < 256) return Buffer.from([24, val]);
      const b = Buffer.alloc(3);
      b[0] = 25;
      b.writeUInt16BE(val, 1);
      return b;
    }
    const n = -1 - val;
    if (n < 24) return Buffer.from([0x20 | n]);
    if (n < 256) return Buffer.from([0x20 | 24, n]);
    throw new Error("Unsupported negative int in test encoder");
  }
  if (Buffer.isBuffer(val)) {
    const hdr =
      val.length < 24
        ? Buffer.from([0x40 | val.length])
        : val.length < 256
        ? Buffer.from([0x40 | 24, val.length])
        : (() => {
            const b = Buffer.alloc(3);
            b[0] = 0x40 | 25;
            b.writeUInt16BE(val.length, 1);
            return b;
          })();
    return Buffer.concat([hdr, val]);
  }
  if (typeof val === "string") {
    const utf = Buffer.from(val, "utf8");
    const hdr =
      utf.length < 24
        ? Buffer.from([0x60 | utf.length])
        : Buffer.from([0x60 | 24, utf.length]);
    return Buffer.concat([hdr, utf]);
  }
  if (val instanceof Map) {
    const parts = [Buffer.from([0xa0 | val.size])];
    for (const [k, v] of val.entries()) {
      parts.push(encodeCbor(k), encodeCbor(v));
    }
    return Buffer.concat(parts);
  }
  throw new Error("Unsupported type in test CBOR encoder");
}

function createFakePhonePasskey(rpId, origin) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "P-256",
  });
  const jwk = publicKey.export({ format: "jwk" });
  const credId = crypto.randomBytes(32);
  const credIdB64 = credId.toString("base64url");
  let counter = 0;

  return {
    credIdB64,
    makeRegistration(challenge) {
      const rpIdHash = crypto.createHash("sha256").update(rpId).digest();
      const flags = Buffer.from([0x01 | 0x04 | 0x40]); // UP + UV + AT
      const signCount = Buffer.alloc(4);
      const aaguid = Buffer.alloc(16);
      const credLen = Buffer.alloc(2);
      credLen.writeUInt16BE(credId.length, 0);

      const coseMap = new Map([
        [1, 2], // EC2
        [3, -7], // ES256
        [-1, 1], // P-256
        [-2, Buffer.from(jwk.x, "base64url")],
        [-3, Buffer.from(jwk.y, "base64url")],
      ]);

      const authData = Buffer.concat([
        rpIdHash,
        flags,
        signCount,
        aaguid,
        credLen,
        credId,
        encodeCbor(coseMap),
      ]);

      const attObj = encodeCbor(
        new Map([
          ["fmt", "none"],
          ["attStmt", new Map()],
          ["authData", authData],
        ])
      );

      const clientDataJSON = Buffer.from(
        JSON.stringify({
          type: "webauthn.create",
          challenge,
          origin,
        })
      ).toString("base64url");

      return {
        id: credIdB64,
        rawId: credIdB64,
        type: "public-key",
        response: {
          clientDataJSON,
          attestationObject: attObj.toString("base64url"),
          transports: ["internal"],
        },
      };
    },
    makeAssertion(challenge, { uv = true, overrideOrigin = origin } = {}) {
      counter += 1;
      const rpIdHash = crypto.createHash("sha256").update(rpId).digest();
      const flags = Buffer.from([0x01 | (uv ? 0x04 : 0x00)]);
      const signCount = Buffer.alloc(4);
      signCount.writeUInt32BE(counter, 0);
      const authenticatorData = Buffer.concat([rpIdHash, flags, signCount]);

      const clientDataBytes = Buffer.from(
        JSON.stringify({
          type: "webauthn.get",
          challenge,
          origin: overrideOrigin,
        })
      );
      const clientDataHash = crypto
        .createHash("sha256")
        .update(clientDataBytes)
        .digest();

      const signature = crypto.sign(
        "sha256",
        Buffer.concat([authenticatorData, clientDataHash]),
        privateKey
      );

      return {
        id: credIdB64,
        rawId: credIdB64,
        type: "public-key",
        response: {
          clientDataJSON: clientDataBytes.toString("base64url"),
          authenticatorData: authenticatorData.toString("base64url"),
          signature: signature.toString("base64url"),
        },
      };
    },
  };
}

test("validateLocalOAuthCallback enforces localhost-only SSRF rules", () => {
  const ok1 = validateLocalOAuthCallback("http://localhost:8085/callback?code=abc");
  assert.equal(ok1.hostname, "127.0.0.1");
  assert.equal(ok1.port, "8085");

  assert.throws(() => validateLocalOAuthCallback("https://evil.com/cb"), /http/);
  assert.throws(() => validateLocalOAuthCallback("http://169.254.169.254:8080/"), /localhost/);
  assert.throws(() => validateLocalOAuthCallback("http://127.0.0.1:80/cb"), /1024-65535/);
  assert.throws(() => validateLocalOAuthCallback("http://127.0.0.1/cb"), /1024-65535/);
});

test("End-to-end WebAuthn pairing, sudo approval, unlock, and OAuth relay", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "passkey-gate-test-"));
  const markerFile = path.join(tmpDir, "unlocked.txt");

  const { config, publicServer, localServer } = createGateServers({
    dataDir: tmpDir,
    publicPort: 0,
    localPort: 0,
    publicOrigin: "https://pc.example.ts.net",
    rpId: "pc.example.ts.net",
    allowedUser: "divyam",
    unlockCommand: `${process.execPath} -e require('fs').writeFileSync(${JSON.stringify(markerFile)},'ok')`,
  });

  await new Promise((r) => publicServer.listen(0, "127.0.0.1", r));
  await new Promise((r) => localServer.listen(0, "127.0.0.1", r));

  // Mock local CLI OAuth HTTP listener
  let receivedOAuthCode = null;
  const oauthCliServer = http.createServer((req, res) => {
    const u = new URL(req.url, "http://127.0.0.1");
    receivedOAuthCode = u.searchParams.get("code");
    res.writeHead(200);
    res.end("Login complete");
  });
  await new Promise((r) => oauthCliServer.listen(0, "127.0.0.1", r));

  try {
    const pubBase = `http://127.0.0.1:${publicServer.address().port}`;
    const locBase = `http://127.0.0.1:${localServer.address().port}`;
    const oauthPort = oauthCliServer.address().port;
    const phone = createFakePhonePasskey("pc.example.ts.net", "https://pc.example.ts.net");

    // 1. Internal API rejects missing Bearer token
    const unauthRes = await fetch(`${locBase}/internal/health`);
    assert.equal(unauthRes.status, 401);

    // 2. Generate pairing code via local internal API
    const pairCodeRes = await fetch(`${locBase}/internal/pairing-code`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${config.internalToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ ttlSec: 120 }),
    });
    assert.equal(pairCodeRes.status, 200);
    const { code: pairingCode } = await pairCodeRes.json();

    // 3. Register phone Passkey via public API
    const regOptsRes = await fetch(`${pubBase}/api/webauthn/register/options`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pairingCode, deviceName: "Pixel 9" }),
    });
    assert.equal(regOptsRes.status, 200);
    const regOpts = await regOptsRes.json();

    const regVerifyRes = await fetch(`${pubBase}/api/webauthn/register/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        pairingCode,
        challenge: regOpts.challenge,
        credential: phone.makeRegistration(regOpts.challenge),
      }),
    });
    assert.equal(regVerifyRes.status, 200);
    const regVerified = await regVerifyRes.json();
    assert.equal(regVerified.ok, true);

    // 4. Simulate PAM sudo approval flow
    const sudoCreateRes = await fetch(`${locBase}/internal/request`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${config.internalToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        kind: "sudo",
        title: "Approve sudo on PC",
        summary: "User: divyam\nService: sudo",
        wait: false,
      }),
    });
    const sudoReq = await sudoCreateRes.json();
    assert.equal(sudoReq.status, "pending");

    const waitPromise = fetch(`${locBase}/internal/request/${sudoReq.id}/wait`, {
      headers: { Authorization: `Bearer ${config.internalToken}` },
    }).then((r) => r.json());

    // Reject assertion if UV (biometric) flag is missing
    const badOpts = await fetch(`${pubBase}/api/webauthn/auth/options`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "approve", requestId: sudoReq.id }),
    }).then((r) => r.json());
    const badVerify = await fetch(`${pubBase}/api/webauthn/auth/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challenge: badOpts.challenge,
        credential: phone.makeAssertion(badOpts.challenge, { uv: false }),
      }),
    });
    assert.equal(badVerify.status, 400);

    // Approve with valid Passkey (UV=true)
    const authOpts = await fetch(`${pubBase}/api/webauthn/auth/options`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "approve", requestId: sudoReq.id }),
    }).then((r) => r.json());
    const authVerify = await fetch(`${pubBase}/api/webauthn/auth/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challenge: authOpts.challenge,
        credential: phone.makeAssertion(authOpts.challenge),
      }),
    });
    assert.equal(authVerify.status, 200);
    const outcome = await waitPromise;
    assert.equal(outcome.status, "approved");

    // 5. Unlock screen via Passkey
    const unlockOpts = await fetch(`${pubBase}/api/webauthn/auth/options`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "unlock" }),
    }).then((r) => r.json());
    const unlockVerify = await fetch(`${pubBase}/api/webauthn/auth/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challenge: unlockOpts.challenge,
        credential: phone.makeAssertion(unlockOpts.challenge),
      }),
    });
    assert.equal(unlockVerify.status, 200);
    assert.equal(fs.readFileSync(markerFile, "utf8"), "ok");

    // 6. OAuth callback relay via Passkey
    const relayOpts = await fetch(`${pubBase}/api/webauthn/auth/options`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "oauth-relay" }),
    }).then((r) => r.json());
    const relayVerify = await fetch(`${pubBase}/api/webauthn/auth/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challenge: relayOpts.challenge,
        callbackUrl: `http://localhost:${oauthPort}/callback?code=secret_oauth_123`,
        credential: phone.makeAssertion(relayOpts.challenge),
      }),
    });
    assert.equal(relayVerify.status, 200);
    assert.equal(receivedOAuthCode, "secret_oauth_123");

    // 7. PWA endpoints & Push Subscription flow
    const manifestRes = await fetch(`${pubBase}/manifest.webmanifest`);
    assert.equal(manifestRes.status, 200);
    const manifest = await manifestRes.json();
    assert.equal(manifest.display, "standalone");

    const swRes = await fetch(`${pubBase}/sw.js`);
    assert.equal(swRes.status, 200);

    const vapidRes = await fetch(`${pubBase}/api/push/vapid-public-key`);
    assert.equal(vapidRes.status, 200);
    const { publicKey: vapidPub } = await vapidRes.json();
    assert.ok(vapidPub.length > 40);

    // Reject unauthenticated push subscription
    const badPushRes = await fetch(`${pubBase}/api/push/subscribe`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pushAuthToken: "invalid", subscription: {} }),
    });
    assert.equal(badPushRes.status, 403);

    // Subscribe via valid pushAuthToken returned on registration
    assert.ok(regVerified.pushAuthToken);
    const subEcdh = crypto.createECDH("prime256v1");
    subEcdh.generateKeys();
    const subAuth = crypto.randomBytes(16);
    const subRes = await fetch(`${pubBase}/api/push/subscribe`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        pushAuthToken: regVerified.pushAuthToken,
        subscription: {
          endpoint: "https://fcm.googleapis.com/fcm/send/fake-endpoint",
          keys: {
            p256dh: subEcdh.getPublicKey().toString("base64url"),
            auth: subAuth.toString("base64url"),
          },
        },
      }),
    });
    assert.equal(subRes.status, 200);
    const subJson = await subRes.json();
    assert.equal(subJson.pushSubscriptionCount, 1);
  } finally {
    publicServer.close();
    localServer.close();
    oauthCliServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("RFC 8291 Web Push encryption and VAPID JWT verify cleanly", () => {
  const vapid = generateVapidKeys();
  const authHeader = createVapidAuthHeader(
    "https://fcm.googleapis.com/fcm/send/abc",
    vapid
  );
  const match = authHeader.match(/^vapid t=([^,]+), k=(.+)$/);
  assert.ok(match);
  const [hdr, pay, sig] = match[1].split(".");
  const pubKeyObj = crypto.createPublicKey({ key: vapid.publicKeyJwk, format: "jwk" });
  const sigOk = crypto.verify(
    "sha256",
    Buffer.from(`${hdr}.${pay}`, "utf8"),
    { key: pubKeyObj, dsaEncoding: "ieee-p1363" },
    Buffer.from(sig, "base64url")
  );
  assert.equal(sigOk, true);

  // Simulate phone PushManager ECDH keypair + auth secret and decrypt payload
  const uaEcdh = crypto.createECDH("prime256v1");
  uaEcdh.generateKeys();
  const uaPub = uaEcdh.getPublicKey(null, "uncompressed");
  const authSecret = crypto.randomBytes(16);

  const packet = encryptWebPushPayload(
    {
      p256dh: uaPub.toString("base64url"),
      auth: authSecret.toString("base64url"),
    },
    { title: "Test", body: "Hello Phone", url: "/approve/123" }
  );

  // Parse RFC 8188 header: salt(16) || rs(4) || idlen(1) || asPub(65)
  const salt = packet.subarray(0, 16);
  const idlen = packet[20];
  assert.equal(idlen, 65);
  const asPub = packet.subarray(21, 21 + idlen);
  const ciphertextAndTag = packet.subarray(21 + idlen);
  const ciphertext = ciphertextAndTag.subarray(0, ciphertextAndTag.length - 16);
  const tag = ciphertextAndTag.subarray(ciphertextAndTag.length - 16);

  const shared = uaEcdh.computeSecret(asPub);
  const ikm = Buffer.from(
    crypto.hkdfSync(
      "sha256",
      shared,
      authSecret,
      Buffer.concat([Buffer.from("WebPush: info\0", "utf8"), uaPub, asPub]),
      32
    )
  );
  const cek = Buffer.from(
    crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\0"), 16)
  );
  const nonce = Buffer.from(
    crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\0"), 12)
  );

  const decipher = crypto.createDecipheriv("aes-128-gcm", cek, nonce);
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  assert.equal(decrypted[decrypted.length - 1], 0x02);
  const parsed = JSON.parse(decrypted.subarray(0, decrypted.length - 1).toString("utf8"));
  assert.deepEqual(parsed, { title: "Test", body: "Hello Phone", url: "/approve/123" });
});

test("Non-expiring pairing code stays valid until used or 10 failed attempts", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "passkey-store-test-"));
  try {
    const store = new GateStore(path.join(tmpDir, "store.json"));
    const { code, expiresAt } = store.createPairingCode(0);
    assert.equal(expiresAt, null);
    assert.equal(store.checkPairingCode("WRONGCODE"), false);
    assert.equal(store.verifyAndConsumePairingCode(code), true);
    assert.equal(store.verifyAndConsumePairingCode(code), false);

    const second = store.createPairingCode(0);
    for (let i = 0; i < 10; i++) {
      assert.equal(store.checkPairingCode("BAD00000"), false);
    }
    assert.equal(store.verifyAndConsumePairingCode(second.code), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
