/**
 * ecs-merkle-box.js
 * Spatial ECS-Rigidbody Char/DWORD Containers, Lossless 2-Bit DNA Codec,
 * and 3-Layer RFC 6962 Domain-Separated Merkle Tree + WebCrypto Ed25519 Seal.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

import { isSmallOrderKey, ed25519PublicKeyHex, trustedEd25519Keys } from "./ed25519-trust.js";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const ECS_MERKLE_LEAF_KEYS = Object.freeze([
  "day",
  "month",
  "year",
  "terminal",
  "dna",
  "code",
  "time",
  "media",
]);

const DNA_ALPHABET = ["A", "C", "G", "T"];
const DNA_LOOKUP = Object.freeze({ A: 0, C: 1, G: 2, T: 3 });

function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (typeof input === "string") return textEncoder.encode(input);
  throw new TypeError("Expected string or Uint8Array");
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function concatBytes(...chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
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

async function sha256Bytes(bytes) {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(digest);
}

/**
 * Seeded Mulberry32 PRNG (deterministic across Node & browser, zero ambient randomness).
 */
export function createMulberry32(seed = 0x6d2b79f5) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function fnv1a32(bytes) {
  let h = 0x811c9dc5;
  for (let i = 0; i < bytes.length; i++) {
    h ^= bytes[i];
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

/**
 * Packs arbitrary text or byte array into boxed Char tokens ([A][B][C])
 * and aligned 32-bit big-endian DWORDs ([A|B|C|D]).
 */
export function packCharsAndDwords(input) {
  const bytes = toBytes(input);
  const decoded = textDecoder.decode(bytes);
  const chars = [];
  let charIdx = 0;
  for (const ch of decoded) {
    const cp = ch.codePointAt(0);
    const chBytes = textEncoder.encode(ch);
    chars.push({
      index: charIdx++,
      char: ch,
      label: cp >= 0x20 && cp <= 0x7e ? ch : `U+${cp.toString(16).toUpperCase()}`,
      codePoint: cp,
      byteHex: bytesToHex(chBytes).toUpperCase(),
    });
  }

  const dwords = [];
  for (let i = 0; i < bytes.length; i += 4) {
    const b0 = bytes[i] ?? 0;
    const b1 = bytes[i + 1] ?? 0;
    const b2 = bytes[i + 2] ?? 0;
    const b3 = bytes[i + 3] ?? 0;
    const value = (((b0 << 24) | (b1 << 16) | (b2 << 8) | b3) >>> 0);
    const slice = [b0, b1, b2, b3].slice(0, Math.min(4, bytes.length - i));
    const printable = slice
      .map((b) => (b >= 0x21 && b <= 0x7e ? String.fromCharCode(b) : "."))
      .join("|");
    dwords.push({
      index: dwords.length,
      value,
      hex: `0x${value.toString(16).toUpperCase().padStart(8, "0")}`,
      bytes: slice,
      label: `[${printable}]`,
    });
  }

  return {
    byteLength: bytes.length,
    chars,
    dwords,
  };
}

/**
 * Deterministic 2D rigidbody spatial containment arena for Char or DWORD boxes.
 * Every entity stays strictly clamped within [r, width - r] x [r, height - r].
 */
export class EcsRigidbodyArena {
  constructor({ width = 460, height = 220, mode = "chars", text = "ECS_DATA_BOX", maxEntities = 36 } = {}) {
    this.width = width;
    this.height = height;
    this.mode = mode === "dwords" ? "dwords" : "chars";
    this.ticks = 0;
    this.wallBounces = 0;
    this.pairCollisions = 0;
    this.outOfBoundsCount = 0;
    this.entities = [];
    this.reset(text, this.mode, maxEntities);
  }

  reset(text = "ECS_DATA_BOX", mode = this.mode, maxEntities = 36) {
    this.mode = mode === "dwords" ? "dwords" : "chars";
    const packed = packCharsAndDwords(text);
    const sourceItems = this.mode === "dwords" ? packed.dwords : packed.chars;
    const count = Math.max(1, Math.min(maxEntities, sourceItems.length));
    const seed = fnv1a32(toBytes(text)) ^ (this.mode === "dwords" ? 0xa5a55a5a : 0x5a5aa5a5);
    const rng = createMulberry32(seed);

    this.ticks = 0;
    this.wallBounces = 0;
    this.pairCollisions = 0;
    this.outOfBoundsCount = 0;
    this.entities = [];

    for (let i = 0; i < count; i++) {
      const item = sourceItems[i] || { label: "[]", hex: "0x00" };
      const r = this.mode === "dwords" ? 20 : 14;
      const mass = this.mode === "dwords" ? 4.0 : 1.0;
      const x = r + 8 + rng() * Math.max(10, this.width - 2 * r - 16);
      const y = r + 8 + rng() * Math.max(10, this.height - 2 * r - 16);
      const angle = rng() * Math.PI * 2;
      const speed = (this.mode === "dwords" ? 55 : 85) + rng() * 65;
      this.entities.push({
        id: i,
        label: String(item.label).slice(0, 9),
        hex: item.hex || item.byteHex || "00",
        r,
        mass,
        x,
        y,
        vx: Math.cos(angle) * speed,
        vy: Math.sin(angle) * speed,
      });
    }
    return this;
  }

  step(dt = 1 / 60) {
    this.ticks += 1;
    const n = this.entities.length;

    for (let i = 0; i < n; i++) {
      const e = this.entities[i];
      e.x += e.vx * dt;
      e.y += e.vy * dt;

      if (e.x - e.r < 0) {
        e.x = e.r;
        e.vx = Math.abs(e.vx);
        this.wallBounces += 1;
      } else if (e.x + e.r > this.width) {
        e.x = this.width - e.r;
        e.vx = -Math.abs(e.vx);
        this.wallBounces += 1;
      }

      if (e.y - e.r < 0) {
        e.y = e.r;
        e.vy = Math.abs(e.vy);
        this.wallBounces += 1;
      } else if (e.y + e.r > this.height) {
        e.y = this.height - e.r;
        e.vy = -Math.abs(e.vy);
        this.wallBounces += 1;
      }
    }

    for (let i = 0; i < n; i++) {
      const a = this.entities[i];
      for (let j = i + 1; j < n; j++) {
        const b = this.entities[j];
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const distSq = dx * dx + dy * dy;
        const minDist = a.r + b.r;
        if (distSq < minDist * minDist) {
          const dist = Math.sqrt(distSq) || 0.001;
          const nx = dx / dist;
          const ny = dy / dist;
          const overlap = (minDist - dist) * 0.5;
          a.x -= nx * overlap;
          a.y -= ny * overlap;
          b.x += nx * overlap;
          b.y += ny * overlap;

          // Keep strictly inside arena walls after separation
          a.x = Math.min(Math.max(a.x, a.r), this.width - a.r);
          a.y = Math.min(Math.max(a.y, a.r), this.height - a.r);
          b.x = Math.min(Math.max(b.x, b.r), this.width - b.r);
          b.y = Math.min(Math.max(b.y, b.r), this.height - b.r);

          const rvx = b.vx - a.vx;
          const rvy = b.vy - a.vy;
          const velAlongNormal = rvx * nx + rvy * ny;
          if (velAlongNormal < 0) {
            const jImpulse = (-(1 + 0.98) * velAlongNormal) / (1 / a.mass + 1 / b.mass);
            const ix = jImpulse * nx;
            const iy = jImpulse * ny;
            a.vx -= ix / a.mass;
            a.vy -= iy / a.mass;
            b.vx += ix / b.mass;
            b.vy += iy / b.mass;
            this.pairCollisions += 1;
          }
        }
      }
    }

    for (let i = 0; i < n; i++) {
      const e = this.entities[i];
      if (e.x < e.r - 1e-6 || e.x > this.width - e.r + 1e-6 || e.y < e.r - 1e-6 || e.y > this.height - e.r + 1e-6) {
        this.outOfBoundsCount += 1;
      }
    }

    return this.stats();
  }

  stats() {
    return {
      mode: this.mode,
      entityCount: this.entities.length,
      ticks: this.ticks,
      wallBounces: this.wallBounces,
      pairCollisions: this.pairCollisions,
      outOfBoundsCount: this.outOfBoundsCount,
    };
  }
}

/**
 * Lossless 2-bit DNA codec: 00->A, 01->C, 10->G, 11->T (MSB-first, 4 bases per byte).
 */
export function encodeBytesToDna2Bit(input) {
  const bytes = toBytes(input);
  const chars = new Array(bytes.length * 4);
  let pos = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    chars[pos++] = DNA_ALPHABET[(b >>> 6) & 0x03];
    chars[pos++] = DNA_ALPHABET[(b >>> 4) & 0x03];
    chars[pos++] = DNA_ALPHABET[(b >>> 2) & 0x03];
    chars[pos++] = DNA_ALPHABET[b & 0x03];
  }
  return chars.join("");
}

export function decodeDna2BitToBytes(seq) {
  if (typeof seq !== "string") throw new TypeError("DNA sequence must be a string");
  const clean = seq.trim().toUpperCase();
  if (clean.length % 4 !== 0) {
    throw new Error(`DNA length (${clean.length}) must be divisible by 4`);
  }
  const out = new Uint8Array(clean.length / 4);
  for (let i = 0; i < out.length; i++) {
    let byte = 0;
    for (let k = 0; k < 4; k++) {
      const ch = clean[i * 4 + k];
      const bits = DNA_LOOKUP[ch];
      if (bits === undefined) {
        throw new Error(`Invalid DNA base '${ch}' at position ${i * 4 + k}`);
      }
      byte = (byte << 2) | bits;
    }
    out[i] = byte;
  }
  return out;
}

/**
 * Computes exact composition, GC%, Shannon entropy (bits/base <= 2.0),
 * Wallace melting temperature (°C), and ssDNA molecular weight (Da).
 */
export function analyzeDna(seq) {
  if (typeof seq !== "string") throw new TypeError("DNA sequence must be a string");
  const clean = seq.trim().toUpperCase();
  const counts = { A: 0, C: 0, G: 0, T: 0 };
  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i];
    if (counts[ch] === undefined) {
      throw new Error(`Invalid DNA base '${ch}' at position ${i}`);
    }
    counts[ch] += 1;
  }
  const n = clean.length;
  let shannon = 0;
  if (n > 0) {
    for (const k of DNA_ALPHABET) {
      if (counts[k] > 0) {
        const p = counts[k] / n;
        shannon -= p * Math.log2(p);
      }
    }
  }
  const gcPercent = n === 0 ? 0 : ((counts.G + counts.C) / n) * 100;
  const tmWallaceC = n === 0
    ? 0
    : n < 14
      ? 2 * (counts.A + counts.T) + 4 * (counts.G + counts.C)
      : 64.9 + (41 * (counts.G + counts.C - 16.4)) / n;
  const molecularWeightDa =
    counts.A * 313.21 + counts.T * 304.2 + counts.C * 289.18 + counts.G * 329.21 - (n > 0 ? 61.96 : 0);

  return {
    length: n,
    counts,
    gcPercent: Number(gcPercent.toFixed(2)),
    shannonEntropyBits: Number(shannon.toFixed(4)),
    tmWallaceC: Number(tmWallaceC.toFixed(2)),
    molecularWeightDa: Number(molecularWeightDa.toFixed(2)),
  };
}

/**
 * Canonicalizes the 8-leaf input struct: [ DAY | Month | Year | Terminal | DNA | Code | Time | Media ].
 */
export function normalizeEcsMerkleLeaves(leavesInput = {}) {
  const normalized = {};
  for (const key of ECS_MERKLE_LEAF_KEYS) {
    normalized[key] = leavesInput[key] === undefined || leavesInput[key] === null ? "" : String(leavesInput[key]);
  }
  return normalized;
}

async function hashLeaf(key, value) {
  const keyBytes = textEncoder.encode(key);
  const valBytes = textEncoder.encode(value);
  return sha256Bytes(concatBytes(new Uint8Array([0x00]), keyBytes, new Uint8Array([0x1f]), valBytes));
}

async function hashInternal(left32, right32) {
  return sha256Bytes(concatBytes(new Uint8Array([0x01]), left32, right32));
}

/**
 * Builds an RFC 6962 Domain-Separated 3-Layer Merkle Tree:
 * - Layer 1 (8 leaves): day, month, year, terminal, dna, code, time, media
 * - Layer 2 lower (4 nodes): pairs (0,1), (2,3), (4,5), (6,7)
 * - Layer 2 upper (2 nodes): pairs (L2[0],L2[1]), (L2[2],L2[3])
 * - Layer 3 (1 root): pair (U[0],U[1])
 */
export async function buildEcsMerkleTree(leavesInput) {
  const normalized = normalizeEcsMerkleLeaves(leavesInput);
  const layer1Bytes = await Promise.all(
    ECS_MERKLE_LEAF_KEYS.map((key) => hashLeaf(key, normalized[key])),
  );

  const layer2Bytes = await Promise.all([
    hashInternal(layer1Bytes[0], layer1Bytes[1]),
    hashInternal(layer1Bytes[2], layer1Bytes[3]),
    hashInternal(layer1Bytes[4], layer1Bytes[5]),
    hashInternal(layer1Bytes[6], layer1Bytes[7]),
  ]);

  const layer2UpperBytes = await Promise.all([
    hashInternal(layer2Bytes[0], layer2Bytes[1]),
    hashInternal(layer2Bytes[2], layer2Bytes[3]),
  ]);

  const rootBytes = await hashInternal(layer2UpperBytes[0], layer2UpperBytes[1]);

  return {
    leafKeys: [...ECS_MERKLE_LEAF_KEYS],
    normalizedLeaves: normalized,
    layer1: layer1Bytes.map(bytesToHex),
    layer2: layer2Bytes.map(bytesToHex),
    layer2Upper: layer2UpperBytes.map(bytesToHex),
    layer3Root: bytesToHex(rootBytes),
  };
}

/**
 * Builds the 3-layer Merkle tree and seals Layer 3 Root with WebCrypto Ed25519.
 */
export async function sealEcsMerkleBundle(leavesInput, options = {}) {
  const sealedAt = options.sealedAt || new Date().toISOString();
  const keyPair =
    options.keyPair ||
    (await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]));
  const tree = await buildEcsMerkleTree(leavesInput);
  const signingPayload = textEncoder.encode(`BBOX_ECS_MERKLE_V2\n${tree.layer3Root}\n${sealedAt}`);
  const sigBuf = await globalThis.crypto.subtle.sign("Ed25519", keyPair.privateKey, signingPayload);
  const spkiBuf = await globalThis.crypto.subtle.exportKey("spki", keyPair.publicKey);
  const sigBytes = new Uint8Array(sigBuf);

  return {
    version: "bbox-ecs-merkle/2",
    algorithm: "RFC6962-SHA256+Ed25519",
    sealedAt,
    leavesInput: tree.normalizedLeaves,
    tree,
    rootHex: tree.layer3Root,
    signatureB64: bytesToBase64(sigBytes),
    publicKeySpkiB64: bytesToBase64(new Uint8Array(spkiBuf)),
    edFxTag: `ED-FX:${bytesToHex(sigBytes.slice(0, 8)).toUpperCase()}`,
  };
}

/**
 * Verifies a sealed 3-Layer ECS Merkle bundle against either its own leaves
 * or a mutated candidate leaves object, reporting exact broken nodes per layer.
 *
 * `options.expectedPublicKeys`: the key(s) the CALLER trusts (64-hex raw key, SPKI base64, JWK, or an array).
 * The key inside the bundle is only accepted if it is one of them; small-order keys are always refused.
 * With no expected key, `ok` is false and `trusted` is false (error NO_TRUSTED_KEY): a bundle signed with
 * any freshly generated key would otherwise verify. `integrityOk` reports everything except trust.
 * For convenience the options object may be passed as the second argument when no candidate leaves are needed.
 */
export async function verifyEcsMerkleBundle(bundle, candidateLeavesInput, options = {}) {
  if (
    candidateLeavesInput &&
    typeof candidateLeavesInput === "object" &&
    "expectedPublicKeys" in candidateLeavesInput &&
    !ECS_MERKLE_LEAF_KEYS.some((k) => k in candidateLeavesInput)
  ) {
    options = candidateLeavesInput;
    candidateLeavesInput = undefined;
  }
  if (!bundle || bundle.version !== "bbox-ecs-merkle/2" || !bundle.tree) {
    return {
      ok: false,
      integrityOk: false,
      trusted: false,
      signatureValid: false,
      rootMatch: false,
      brokenLayer1: [],
      brokenLayer2: [],
      brokenLayer2Upper: [],
      rootBroken: true,
      tamperedKeys: [],
      error: "INVALID_MERKLE_BUNDLE",
    };
  }

  let signatureValid = false;
  let keyError = null;
  const publicKeyHex = ed25519PublicKeyHex(String(bundle.publicKeySpkiB64 || ""));
  if (!publicKeyHex || /^[0-9a-f]{64}$/i.test(String(bundle.publicKeySpkiB64 || ""))) keyError = "INVALID_PUBLIC_KEY";
  else if (isSmallOrderKey(publicKeyHex)) keyError = "SMALL_ORDER_PUBLIC_KEY";
  if (!keyError) try {
    const pubKey = await globalThis.crypto.subtle.importKey(
      "spki",
      base64ToBytes(bundle.publicKeySpkiB64),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    const signingPayload = textEncoder.encode(`BBOX_ECS_MERKLE_V2\n${bundle.rootHex}\n${bundle.sealedAt}`);
    signatureValid = await globalThis.crypto.subtle.verify(
      "Ed25519",
      pubKey,
      base64ToBytes(bundle.signatureB64),
      signingPayload,
    );
  } catch {
    signatureValid = false;
  }

  const leavesToVerify = candidateLeavesInput ?? bundle.leavesInput;
  const recomputedTree = await buildEcsMerkleTree(leavesToVerify);

  const brokenLayer1 = [];
  const tamperedKeys = [];
  for (let i = 0; i < ECS_MERKLE_LEAF_KEYS.length; i++) {
    if (recomputedTree.layer1[i] !== bundle.tree.layer1[i]) {
      brokenLayer1.push(i);
      tamperedKeys.push(ECS_MERKLE_LEAF_KEYS[i]);
    }
  }

  const brokenLayer2 = [];
  for (let i = 0; i < 4; i++) {
    if (recomputedTree.layer2[i] !== bundle.tree.layer2[i]) {
      brokenLayer2.push(i);
    }
  }

  const brokenLayer2Upper = [];
  for (let i = 0; i < 2; i++) {
    if (recomputedTree.layer2Upper[i] !== bundle.tree.layer2Upper[i]) {
      brokenLayer2Upper.push(i);
    }
  }

  const rootMatch = recomputedTree.layer3Root === bundle.rootHex;
  const integrityOk =
    signatureValid &&
    rootMatch &&
    brokenLayer1.length === 0 &&
    brokenLayer2.length === 0 &&
    brokenLayer2Upper.length === 0;

  const keys = trustedEd25519Keys(options.expectedPublicKeys);
  let error = keyError;
  let trusted = false;
  if (keys === null) error = error || "NO_TRUSTED_KEY";
  else if (!publicKeyHex || !keys.has(publicKeyHex)) error = error || "UNTRUSTED_PUBLIC_KEY";
  else trusted = signatureValid;
  const ok = integrityOk && trusted;

  return {
    ok,
    integrityOk,
    trusted,
    publicKeyHex,
    ...(error ? { error } : {}),
    signatureValid,
    rootMatch,
    recomputedTree,
    brokenLayer1,
    brokenLayer2,
    brokenLayer2Upper,
    rootBroken: !integrityOk,
    tamperedKeys,
  };
}
