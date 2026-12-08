import crypto from "node:crypto";
import { decodeCbor } from "./cbor.mjs";

export function toBase64Url(buf) {
  return Buffer.from(buf).toString("base64url");
}

export function fromBase64Url(str) {
  return Buffer.from(str, "base64url");
}

/**
 * Convert a COSE key Map (from attestedCredentialData) into JWK + Node KeyObject.
 * Supports ES256 (EC2 P-256, alg -7), RS256 (RSA, alg -257), and EdDSA (OKP Ed25519, alg -8).
 */
export function coseKeyToJwk(coseMap) {
  if (!(coseMap instanceof Map)) {
    throw new Error("COSE key must be a CBOR Map");
  }
  const kty = coseMap.get(1);
  const alg = coseMap.get(3);

  if (kty === 2 && alg === -7) {
    // EC2 P-256
    const crv = coseMap.get(-1);
    const x = coseMap.get(-2);
    const y = coseMap.get(-3);
    if (crv !== 1 || !Buffer.isBuffer(x) || !Buffer.isBuffer(y)) {
      throw new Error("Invalid EC2 P-256 COSE key parameters");
    }
    return {
      alg,
      jwk: {
        kty: "EC",
        crv: "P-256",
        x: toBase64Url(x),
        y: toBase64Url(y),
      },
    };
  }

  if (kty === 3 && alg === -257) {
    // RSA RS256
    const n = coseMap.get(-1);
    const e = coseMap.get(-2);
    if (!Buffer.isBuffer(n) || !Buffer.isBuffer(e)) {
      throw new Error("Invalid RSA COSE key parameters");
    }
    return {
      alg,
      jwk: {
        kty: "RSA",
        n: toBase64Url(n),
        e: toBase64Url(e),
      },
    };
  }

  if (kty === 1 && alg === -8) {
    // OKP Ed25519
    const crv = coseMap.get(-1);
    const x = coseMap.get(-2);
    if (crv !== 6 || !Buffer.isBuffer(x)) {
      throw new Error("Invalid Ed25519 COSE key parameters");
    }
    return {
      alg,
      jwk: {
        kty: "OKP",
        crv: "Ed25519",
        x: toBase64Url(x),
      },
    };
  }

  throw new Error(`Unsupported COSE key type/alg: kty=${kty}, alg=${alg}`);
}

/**
 * Parse WebAuthn authenticatorData bytes.
 */
export function parseAuthData(authData, expectAttestedCredential = false) {
  const buf = Buffer.isBuffer(authData) ? authData : Buffer.from(authData);
  if (buf.length < 37) {
    throw new Error("authenticatorData too short");
  }

  const rpIdHash = buf.subarray(0, 32);
  const flags = buf[32];
  const userPresent = Boolean(flags & 0x01);
  const userVerified = Boolean(flags & 0x04);
  const backupEligible = Boolean(flags & 0x08);
  const backedUp = Boolean(flags & 0x10);
  const attestedDataIncluded = Boolean(flags & 0x40);
  const signCount = buf.readUInt32BE(33);

  let credentialId = null;
  let coseKey = null;

  if (expectAttestedCredential) {
    if (!attestedDataIncluded) {
      throw new Error("Attested credential data flag not set");
    }
    if (buf.length < 55) {
      throw new Error("authenticatorData too short for attested credential");
    }
    const credIdLen = buf.readUInt16BE(53);
    const credIdStart = 55;
    const credIdEnd = credIdStart + credIdLen;
    if (buf.length <= credIdEnd) {
      throw new Error("Truncated credentialId in authenticatorData");
    }
    credentialId = buf.subarray(credIdStart, credIdEnd);
    const { value } = decodeCbor(buf.subarray(credIdEnd));
    coseKey = coseKeyToJwk(value);
  }

  return {
    rpIdHash,
    flags,
    userPresent,
    userVerified,
    backupEligible,
    backedUp,
    attestedDataIncluded,
    signCount,
    credentialId,
    coseKey,
  };
}

function assertClientData({
  clientDataJSONB64,
  expectedType,
  expectedChallenge,
  expectedOrigin,
}) {
  const clientDataBytes = fromBase64Url(clientDataJSONB64);
  const clientData = JSON.parse(clientDataBytes.toString("utf8"));

  if (clientData.type !== expectedType) {
    throw new Error(
      `Invalid clientData.type: got ${clientData.type}, expected ${expectedType}`
    );
  }
  if (clientData.challenge !== expectedChallenge) {
    throw new Error("WebAuthn challenge mismatch");
  }
  if (clientData.origin !== expectedOrigin) {
    throw new Error(
      `WebAuthn origin mismatch: got ${clientData.origin}, expected ${expectedOrigin}`
    );
  }

  return { clientData, clientDataBytes };
}

function assertRpIdHash(rpIdHash, rpId) {
  const expected = crypto.createHash("sha256").update(rpId, "utf8").digest();
  if (!crypto.timingSafeEqual(rpIdHash, expected)) {
    throw new Error("WebAuthn rpIdHash mismatch");
  }
}

/**
 * Verify WebAuthn registration response (navigator.credentials.create).
 */
export function verifyRegistrationResponse({
  credential,
  expectedChallenge,
  expectedOrigin,
  expectedRpId,
}) {
  if (!credential?.response?.clientDataJSON || !credential?.response?.attestationObject) {
    throw new Error("Missing registration credential response fields");
  }

  assertClientData({
    clientDataJSONB64: credential.response.clientDataJSON,
    expectedType: "webauthn.create",
    expectedChallenge,
    expectedOrigin,
  });

  const attObjBytes = fromBase64Url(credential.response.attestationObject);
  const { value: attObj } = decodeCbor(attObjBytes);
  if (!(attObj instanceof Map)) {
    throw new Error("attestationObject must be a CBOR Map");
  }

  const authData = attObj.get("authData");
  if (!Buffer.isBuffer(authData)) {
    throw new Error("Missing authData in attestationObject");
  }

  const parsed = parseAuthData(authData, true);
  assertRpIdHash(parsed.rpIdHash, expectedRpId);

  if (!parsed.userPresent) {
    throw new Error("User Presence (UP) flag was not set");
  }
  if (!parsed.userVerified) {
    throw new Error("User Verification (UV) flag was not set");
  }

  // Validate that Node crypto can construct the public key object
  crypto.createPublicKey({ key: parsed.coseKey.jwk, format: "jwk" });

  return {
    credentialId: toBase64Url(parsed.credentialId),
    publicKeyJwk: parsed.coseKey.jwk,
    alg: parsed.coseKey.alg,
    signCount: parsed.signCount,
    transports: Array.isArray(credential.response.transports)
      ? credential.response.transports
      : ["internal", "hybrid"],
  };
}

/**
 * Verify WebAuthn authentication assertion (navigator.credentials.get).
 */
export function verifyAuthenticationResponse({
  credential,
  storedCredential,
  expectedChallenge,
  expectedOrigin,
  expectedRpId,
}) {
  if (
    !credential?.response?.clientDataJSON ||
    !credential?.response?.authenticatorData ||
    !credential?.response?.signature
  ) {
    throw new Error("Missing authentication assertion fields");
  }

  const { clientDataBytes } = assertClientData({
    clientDataJSONB64: credential.response.clientDataJSON,
    expectedType: "webauthn.get",
    expectedChallenge,
    expectedOrigin,
  });

  const authDataBytes = fromBase64Url(credential.response.authenticatorData);
  const parsed = parseAuthData(authDataBytes, false);
  assertRpIdHash(parsed.rpIdHash, expectedRpId);

  if (!parsed.userPresent) {
    throw new Error("User Presence (UP) flag was not set");
  }
  if (!parsed.userVerified) {
    throw new Error("User Verification (UV) flag was not set");
  }

  if (
    (parsed.signCount > 0 || storedCredential.signCount > 0) &&
    parsed.signCount <= storedCredential.signCount
  ) {
    throw new Error("WebAuthn signature counter did not increase (possible clone)");
  }

  const clientDataHash = crypto
    .createHash("sha256")
    .update(clientDataBytes)
    .digest();
  const signedPayload = Buffer.concat([authDataBytes, clientDataHash]);
  const signatureBytes = fromBase64Url(credential.response.signature);
  const keyObj = crypto.createPublicKey({
    key: storedCredential.publicKeyJwk,
    format: "jwk",
  });

  const digestAlg = storedCredential.alg === -8 ? null : "sha256";
  const ok = crypto.verify(digestAlg, signedPayload, keyObj, signatureBytes);
  if (!ok) {
    throw new Error("Invalid WebAuthn passkey signature");
  }

  return {
    newSignCount: parsed.signCount,
  };
}
