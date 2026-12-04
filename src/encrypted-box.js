/**
 * encrypted-box.js
 * Authenticated & Compressed State Capsules (PBKDF2-HMAC-SHA256 >= 210,000 + AES-256-GCM + SHA-256)
 * and 9-State Epistemic TruthLedger.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const CAPSULE_MAGIC = "BENC";
export const CAPSULE_VERSION = 2;
export const MIN_PBKDF2_ITERATIONS = 210000;
// The iteration count is read from the capsule header before anything is authenticated, so an attacker can
// set it. Without a ceiling a capsule with 0xFFFFFFFF iterations costs about 18 minutes of CPU per attempt.
export const MAX_PBKDF2_ITERATIONS = 2000000;
const HEADER_BYTES = 38; // 4B magic + 1B ver + 1B flags + 4B iter + 16B salt + 12B iv

export const TRUTH_STATES = Object.freeze([
  "VERIFIED_BY_SOURCE",
  "VERIFIED_BY_EXEC",
  "VERIFIED_BY_TEST",
  "OBSERVED",
  "INFERRED",
  "CLAIMED",
  "NOT_YET_VERIFIED",
  "CONTRADICTED",
  "UNKNOWN",
]);

const TRUTH_STATE_SET = new Set(TRUTH_STATES);
// States that assert something was checked or refuted: they must carry evidence.
const EVIDENCE_REQUIRED_STATES = new Set(["VERIFIED_BY_SOURCE", "VERIFIED_BY_EXEC", "VERIFIED_BY_TEST", "CONTRADICTED"]);

function assertEvidence(state, evidence) {
  if (EVIDENCE_REQUIRED_STATES.has(state) && String(evidence ?? "").trim() === "") {
    throw new Error(`EVIDENCE_REQUIRED: state '${state}' needs non-empty evidence`);
  }
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function bytesToBase64(bytes) {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(b64) {
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(b64, "base64"));
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function gzipCompressIfAvailable(rawBytes) {
  if (typeof globalThis.CompressionStream !== "function") {
    return { data: rawBytes, gzipped: false };
  }
  const stream = new globalThis.CompressionStream("gzip");
  const writer = stream.writable.getWriter();
  writer.write(rawBytes);
  writer.close();
  const ab = await new Response(stream.readable).arrayBuffer();
  return { data: new Uint8Array(ab), gzipped: true };
}

async function gzipDecompress(bytes) {
  if (typeof globalThis.DecompressionStream !== "function") {
    throw new Error("DecompressionStream('gzip') not available in this runtime");
  }
  const stream = new globalThis.DecompressionStream("gzip");
  const writer = stream.writable.getWriter();
  writer.write(bytes);
  writer.close();
  const ab = await new Response(stream.readable).arrayBuffer();
  return new Uint8Array(ab);
}

async function deriveAesKey(passphrase, salt, iterations) {
  const baseKey = await globalThis.crypto.subtle.importKey(
    "raw",
    textEncoder.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return globalThis.crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt,
      iterations,
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * Encrypts a JSON-serializable state snapshot into an authenticated binary capsule:
 * [Header 38B][4B ctLen][AES-256-GCM Ciphertext+Tag (AAD=Header)][32B SHA-256].
 * Note: Forward secrecy / destruction relies on cryptographic key/passphrase erasure.
 */
export async function encryptBoxSnapshot(payloadObj, passphrase, options = {}) {
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    throw new Error("EMPTY_PASSPHRASE: passphrase must be a non-empty string");
  }
  const iterations = options.iterations ?? MIN_PBKDF2_ITERATIONS;
  if (Number.isInteger(iterations) && iterations > (options.maxIterations ?? MAX_PBKDF2_ITERATIONS)) {
    throw new Error(`EXCESSIVE_PBKDF2_ITERATIONS: ${iterations} > ${options.maxIterations ?? MAX_PBKDF2_ITERATIONS}`);
  }
  if (!Number.isInteger(iterations) || iterations < MIN_PBKDF2_ITERATIONS) {
    throw new Error(`WEAK_PBKDF2_ITERATIONS: requires integer >= ${MIN_PBKDF2_ITERATIONS}`);
  }

  const rawJsonBytes = textEncoder.encode(JSON.stringify(payloadObj));
  const { data: plainForCipher, gzipped } = await gzipCompressIfAvailable(rawJsonBytes);

  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));

  const header = new Uint8Array(HEADER_BYTES);
  header[0] = 0x42; // 'B'
  header[1] = 0x45; // 'E'
  header[2] = 0x4e; // 'N'
  header[3] = 0x43; // 'C'
  header[4] = CAPSULE_VERSION;
  header[5] = gzipped ? 0x01 : 0x00;
  const hv = new DataView(header.buffer);
  hv.setUint32(6, iterations, false);
  header.set(salt, 10);
  header.set(iv, 26);

  const aesKey = await deriveAesKey(passphrase, salt, iterations);
  const cipherBuf = await globalThis.crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: header,
    },
    aesKey,
    plainForCipher,
  );
  const cipherBytes = new Uint8Array(cipherBuf);

  const bodyLen = HEADER_BYTES + 4 + cipherBytes.length;
  const out = new Uint8Array(bodyLen + 32);
  out.set(header, 0);
  new DataView(out.buffer).setUint32(HEADER_BYTES, cipherBytes.length, false);
  out.set(cipherBytes, HEADER_BYTES + 4);

  const envelopeSha = new Uint8Array(
    await globalThis.crypto.subtle.digest("SHA-256", out.subarray(0, bodyLen)),
  );
  out.set(envelopeSha, bodyLen);

  return {
    bytes: out,
    base64: bytesToBase64(out),
    sha256Hex: bytesToHex(envelopeSha),
    iterations,
    gzipped,
    plaintextBytes: rawJsonBytes.length,
    compressedBytes: plainForCipher.length,
    totalBytes: out.length,
  };
}

/**
 * Verifies integrity footer, AAD header, and AES-256-GCM authentication tag,
 * returning { ok: true, payload, metadata } or fail-closed { ok: false, code, error }.
 */
export async function decryptBoxSnapshot(bytesOrBase64, passphrase, options = {}) {
  const maxIterations = options.maxIterations ?? MAX_PBKDF2_ITERATIONS;
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    return { ok: false, code: "EMPTY_PASSPHRASE", error: "Passphrase must be non-empty" };
  }

  let bytes;
  try {
    bytes = bytesOrBase64 instanceof Uint8Array ? bytesOrBase64 : base64ToBytes(String(bytesOrBase64).trim());
  } catch (err) {
    return { ok: false, code: "INVALID_CAPSULE_ENCODING", error: err.message };
  }

  if (bytes.length < HEADER_BYTES + 4 + 16 + 32) {
    return { ok: false, code: "CAPSULE_TRUNCATED", error: "Capsule smaller than minimum envelope size" };
  }

  const magic = String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3]);
  if (magic !== CAPSULE_MAGIC) {
    return { ok: false, code: "INVALID_MAGIC", error: `Expected magic ${CAPSULE_MAGIC}, got ${magic}` };
  }
  const version = bytes[4];
  if (version !== CAPSULE_VERSION) {
    return { ok: false, code: "UNSUPPORTED_VERSION", error: `Unsupported capsule version ${version}` };
  }

  const bodyLen = bytes.length - 32;
  const expectedFooter = bytes.subarray(bodyLen);
  const actualFooter = new Uint8Array(
    await globalThis.crypto.subtle.digest("SHA-256", bytes.subarray(0, bodyLen)),
  );
  if (!constantTimeEqual(expectedFooter, actualFooter)) {
    return {
      ok: false,
      code: "CAPSULE_SHA256_MISMATCH",
      error: "Outer SHA-256 envelope check failed (ciphertext or header tampered)",
    };
  }

  const flags = bytes[5];
  const gzipped = (flags & 0x01) !== 0;
  const iterations = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(6, false);
  if (iterations < MIN_PBKDF2_ITERATIONS) {
    return {
      ok: false,
      code: "WEAK_PBKDF2_ITERATIONS",
      error: `Refusing capsule with iterations=${iterations} < ${MIN_PBKDF2_ITERATIONS}`,
    };
  }
  if (iterations > maxIterations) {
    return {
      ok: false,
      code: "EXCESSIVE_PBKDF2_ITERATIONS",
      error: `Refusing capsule with iterations=${iterations} > ${maxIterations} (header is unauthenticated)`,
    };
  }

  const header = bytes.subarray(0, HEADER_BYTES);
  const salt = bytes.subarray(10, 26);
  const iv = bytes.subarray(26, 38);
  const ctLen = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(HEADER_BYTES, false);
  if (HEADER_BYTES + 4 + ctLen !== bodyLen) {
    return { ok: false, code: "CIPHERTEXT_LENGTH_MISMATCH", error: "Invalid ciphertext length field" };
  }
  const cipherBytes = bytes.subarray(HEADER_BYTES + 4, bodyLen);

  try {
    const aesKey = await deriveAesKey(passphrase, salt, iterations);
    const plainBuf = await globalThis.crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: header,
      },
      aesKey,
      cipherBytes,
    );
    let plainBytes = new Uint8Array(plainBuf);
    if (gzipped) {
      plainBytes = await gzipDecompress(plainBytes);
    }
    const payload = JSON.parse(textDecoder.decode(plainBytes));
    return {
      ok: true,
      payload,
      metadata: {
        version,
        gzipped,
        iterations,
        totalBytes: bytes.length,
        sha256Hex: bytesToHex(actualFooter),
      },
    };
  } catch {
    return {
      ok: false,
      code: "AES_GCM_AUTH_FAILED",
      error: "Authentication failed (wrong passphrase or modified ciphertext/AAD)",
    };
  }
}

/**
 * 9-State Epistemic TruthLedger for tracking verified vs claimed vs contradicted assertions.
 */
export class TruthLedger {
  constructor(initialEntries = []) {
    this.entries = new Map();
    for (const entry of initialEntries) {
      this.record(entry.id, entry.claim, entry.state, entry.evidence || "", entry.updatedAt);
    }
  }

  static assertValidState(state) {
    if (!TRUTH_STATE_SET.has(state)) {
      throw new Error(`INVALID_TRUTH_STATE: '${state}' is not one of ${TRUTH_STATES.join(", ")}`);
    }
  }

  record(id, claim, state, evidence = "", timestamp = new Date().toISOString()) {
    if (!id || typeof id !== "string") throw new Error("TruthLedger entry id must be a non-empty string");
    TruthLedger.assertValidState(state);
    assertEvidence(state, evidence);
    const item = {
      id,
      claim: String(claim),
      state,
      evidence: String(evidence),
      updatedAt: timestamp,
      history: [{ state, evidence: String(evidence), at: timestamp }],
    };
    this.entries.set(id, item);
    return item;
  }

  transition(id, nextState, evidence = "", timestamp = new Date().toISOString()) {
    TruthLedger.assertValidState(nextState);
    assertEvidence(nextState, evidence);
    const existing = this.entries.get(id);
    if (!existing) {
      throw new Error(`UNKNOWN_LEDGER_ENTRY: '${id}'`);
    }
    existing.state = nextState;
    existing.evidence = String(evidence);
    existing.updatedAt = timestamp;
    existing.history.push({ state: nextState, evidence: String(evidence), at: timestamp });
    return existing;
  }

  get(id) {
    return this.entries.get(id) || null;
  }

  list() {
    return Array.from(this.entries.values());
  }

  summary() {
    const counts = {};
    for (const s of TRUTH_STATES) counts[s] = 0;
    for (const entry of this.entries.values()) {
      counts[entry.state] = (counts[entry.state] || 0) + 1;
    }
    return {
      total: this.entries.size,
      counts,
      allEntries: this.list(),
    };
  }

  toJSON() {
    return {
      schema: "boundary-box/truth-ledger/1",
      states: TRUTH_STATES,
      entries: this.list(),
    };
  }

  static fromJSON(obj) {
    if (!obj || !Array.isArray(obj.entries)) {
      throw new Error("INVALID_TRUTH_LEDGER_JSON");
    }
    const ledger = new TruthLedger();
    for (const entry of obj.entries) {
      TruthLedger.assertValidState(entry.state);
      ledger.entries.set(entry.id, {
        id: entry.id,
        claim: String(entry.claim),
        state: entry.state,
        evidence: String(entry.evidence || ""),
        updatedAt: entry.updatedAt || new Date().toISOString(),
        history: Array.isArray(entry.history) ? entry.history.slice() : [],
      });
    }
    return ledger;
  }
}
