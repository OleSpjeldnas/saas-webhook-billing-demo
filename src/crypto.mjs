/**
 * Controlled-Environment Demonstration
 * Shared SHA-256 and HMAC-SHA256 implementation compatible with both Node.js (>=18)
 * and browsers (Web Crypto API when available, with a pure-JS FIPS 180-4 fallback
 * so staging demos work deterministically over HTTPS, localhost, and file://).
 */

const textEncoder = new TextEncoder();

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(x, n) {
  return (x >>> n) | (x << (32 - n));
}

export function sha256BytesFallback(inputBytes) {
  const msg = inputBytes instanceof Uint8Array ? inputBytes : textEncoder.encode(String(inputBytes));
  const bitLen = msg.length * 8;
  const paddedLen = Math.ceil((msg.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(msg);
  padded[msg.length] = 0x80;

  const view = new DataView(padded.buffer);
  const highBits = Math.floor(bitLen / 0x100000000);
  const lowBits = bitLen >>> 0;
  view.setUint32(paddedLen - 8, highBits, false);
  view.setUint32(paddedLen - 4, lowBits, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return out;
}

export function hmacSha256BytesFallback(secret, message) {
  const blockSize = 64;
  let keyBytes = secret instanceof Uint8Array ? secret : textEncoder.encode(String(secret));
  if (keyBytes.length > blockSize) {
    keyBytes = sha256BytesFallback(keyBytes);
  }
  const keyPadded = new Uint8Array(blockSize);
  keyPadded.set(keyBytes);

  const oKeyPad = new Uint8Array(blockSize);
  const iKeyPad = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i += 1) {
    oKeyPad[i] = keyPadded[i] ^ 0x5c;
    iKeyPad[i] = keyPadded[i] ^ 0x36;
  }

  const msgBytes = message instanceof Uint8Array ? message : textEncoder.encode(String(message));
  const inner = new Uint8Array(blockSize + msgBytes.length);
  inner.set(iKeyPad, 0);
  inner.set(msgBytes, blockSize);
  const innerHash = sha256BytesFallback(inner);

  const outer = new Uint8Array(blockSize + innerHash.length);
  outer.set(oKeyPad, 0);
  outer.set(innerHash, blockSize);
  return sha256BytesFallback(outer);
}

export function bytesToHex(bytes) {
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export function timingSafeEqualBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export async function computeHmacSha256Hex(secret, message) {
  if (globalThis.crypto && globalThis.crypto.subtle) {
    const key = await globalThis.crypto.subtle.importKey(
      "raw",
      textEncoder.encode(String(secret)),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const sigBuffer = await globalThis.crypto.subtle.sign(
      "HMAC",
      key,
      textEncoder.encode(String(message)),
    );
    return bytesToHex(new Uint8Array(sigBuffer));
  }
  return bytesToHex(hmacSha256BytesFallback(secret, message));
}

export async function signWebhookPayload({ secret, rawBody, timestampSec }) {
  const ts = Number.isInteger(timestampSec) ? timestampSec : Math.floor(Date.now() / 1000);
  const signedContent = `${ts}.${rawBody}`;
  const v1 = await computeHmacSha256Hex(secret, signedContent);
  return `t=${ts},v1=${v1}`;
}

export function parseSignatureHeader(headerValue) {
  if (typeof headerValue !== "string" || !headerValue.trim()) {
    return null;
  }
  const parts = headerValue.split(",").map((part) => part.trim());
  let timestampSec = null;
  let signatureHex = null;
  for (const part of parts) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k === "t" && /^\d+$/.test(v)) {
      timestampSec = Number(v);
    } else if (k === "v1" && /^[0-9a-fA-F]{64}$/.test(v)) {
      signatureHex = v.toLowerCase();
    }
  }
  if (timestampSec === null || signatureHex === null) {
    return null;
  }
  return { timestampSec, signatureHex };
}

export async function verifyWebhookSignature({
  secret,
  rawBody,
  signatureHeader,
  nowSec,
  toleranceSec = 300,
}) {
  const parsed = parseSignatureHeader(signatureHeader);
  if (!parsed) {
    return { valid: false, reason: "malformed_signature_header" };
  }
  const currentSec = Number.isFinite(nowSec) ? nowSec : Math.floor(Date.now() / 1000);
  const ageSec = Math.abs(currentSec - parsed.timestampSec);
  if (ageSec > toleranceSec) {
    return {
      valid: false,
      reason: "replay_window_exceeded",
      ageSec,
      toleranceSec,
    };
  }
  const expectedHex = await computeHmacSha256Hex(secret, `${parsed.timestampSec}.${rawBody}`);
  const expectedBytes = hexToBytes(expectedHex);
  const providedBytes = hexToBytes(parsed.signatureHex);
  if (!expectedBytes || !providedBytes || !timingSafeEqualBytes(expectedBytes, providedBytes)) {
    return { valid: false, reason: "invalid_hmac_signature" };
  }
  return { valid: true, timestampSec: parsed.timestampSec, ageSec };
}
