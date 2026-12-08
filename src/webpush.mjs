import crypto from "node:crypto";

/**
 * Generate a VAPID P-256 keypair (stored as JWK + URL-safe base64 raw public key).
 */
export function generateVapidKeys() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "P-256",
  });
  const pubJwk = publicKey.export({ format: "jwk" });
  const privJwk = privateKey.export({ format: "jwk" });

  // Uncompressed 65-byte EC point: 0x04 || x (32) || y (32)
  const rawPub = Buffer.concat([
    Buffer.from([0x04]),
    Buffer.from(pubJwk.x, "base64url"),
    Buffer.from(pubJwk.y, "base64url"),
  ]);

  return {
    publicKey: rawPub.toString("base64url"),
    publicKeyJwk: pubJwk,
    privateKeyJwk: privJwk,
  };
}

/**
 * Create a VAPID Authorization header (RFC 8292) for a Push endpoint.
 */
export function createVapidAuthHeader(endpoint, vapidKeys, subject = "mailto:passkey-gate@localhost") {
  const aud = new URL(endpoint).origin;
  const exp = Math.floor(Date.now() / 1000) + 12 * 3600;

  const header = Buffer.from(JSON.stringify({ typ: "JWT", alg: "ES256" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ aud, exp, sub: subject })).toString("base64url");
  const signingInput = `${header}.${payload}`;

  const privKey = crypto.createPrivateKey({
    key: vapidKeys.privateKeyJwk,
    format: "jwk",
  });

  const sig = crypto.sign("sha256", Buffer.from(signingInput, "utf8"), {
    key: privKey,
    dsaEncoding: "ieee-p1363",
  });

  const jwt = `${signingInput}.${sig.toString("base64url")}`;
  return `vapid t=${jwt}, k=${vapidKeys.publicKey}`;
}

/**
 * Encrypt a Web Push payload using RFC 8291 (aes128gcm) + RFC 8188.
 */
export function encryptWebPushPayload(subscriptionKeys, payloadObject) {
  const clientPublicKey = Buffer.from(subscriptionKeys.p256dh, "base64url");
  const authSecret = Buffer.from(subscriptionKeys.auth, "base64url");
  if (clientPublicKey.length !== 65 || clientPublicKey[0] !== 0x04) {
    throw new Error("Invalid Web Push p256dh public key");
  }
  if (authSecret.length !== 16) {
    throw new Error("Invalid Web Push auth secret");
  }

  const ecdh = crypto.createECDH("prime256v1");
  ecdh.generateKeys();
  const asPublic = ecdh.getPublicKey(null, "uncompressed");
  const ecdhSecret = ecdh.computeSecret(clientPublicKey);

  const salt = crypto.randomBytes(16);

  // RFC 8291 Section 3.3: IKM = HKDF(auth_secret, ecdh_secret, "WebPush: info\0" || ua_pub || as_pub, 32)
  const keyInfo = Buffer.concat([
    Buffer.from("WebPush: info\0", "utf8"),
    clientPublicKey,
    asPublic,
  ]);
  const ikm = Buffer.from(
    crypto.hkdfSync("sha256", ecdhSecret, authSecret, keyInfo, 32)
  );

  // Content Encryption Key (16 bytes) & Nonce (12 bytes)
  const cek = Buffer.from(
    crypto.hkdfSync(
      "sha256",
      ikm,
      salt,
      Buffer.from("Content-Encoding: aes128gcm\0", "utf8"),
      16
    )
  );
  const nonce = Buffer.from(
    crypto.hkdfSync(
      "sha256",
      ikm,
      salt,
      Buffer.from("Content-Encoding: nonce\0", "utf8"),
      12
    )
  );

  const plaintext = Buffer.from(JSON.stringify(payloadObject), "utf8");
  const record = Buffer.concat([plaintext, Buffer.from([0x02])]);

  const cipher = crypto.createCipheriv("aes-128-gcm", cek, nonce);
  const encrypted = Buffer.concat([cipher.update(record), cipher.final()]);
  const tag = cipher.getAuthTag();

  // RFC 8188 header: salt(16) || rs(4 BE) || idlen(1) || keyid(65)
  const header = Buffer.alloc(16 + 4 + 1 + asPublic.length);
  salt.copy(header, 0);
  header.writeUInt32BE(4096, 16);
  header[20] = asPublic.length;
  asPublic.copy(header, 21);

  return Buffer.concat([header, encrypted, tag]);
}

/**
 * Send a Web Push notification to a browser PushSubscription.
 */
export async function sendWebPush(subscription, vapidKeys, payloadObject, { ttl = 90, urgency = "high" } = {}) {
  const body = encryptWebPushPayload(subscription.keys, payloadObject);
  const authorization = createVapidAuthHeader(subscription.endpoint, vapidKeys);

  const res = await fetch(subscription.endpoint, {
    method: "POST",
    headers: {
      Authorization: authorization,
      "Content-Encoding": "aes128gcm",
      "Content-Type": "application/octet-stream",
      TTL: String(ttl),
      Urgency: urgency,
    },
    body,
  });

  return {
    ok: res.ok,
    status: res.status,
    gone: res.status === 404 || res.status === 410,
  };
}
