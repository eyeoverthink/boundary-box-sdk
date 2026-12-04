/**
 * Immutable Self-Contained Media Boundary Box (H5b)
 * Pure-JS ISO 15948 PNG RGBA encoder/decoder embedding an ancillary `bbOx` chunk
 * with pixel SHA-256, Boundary Box policy, parent lineage digest, and Ed25519 signature.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

import { isSmallOrderKey, ed25519PublicKeyHex, trustedEd25519Keys } from "./ed25519-trust.js";

const PNG_MAGIC = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

const CRC32_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[i] = c >>> 0;
  }
  return t;
})();

function crc32Bytes(typeBytes, dataBytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < typeBytes.length; i++) {
    crc = CRC32_TABLE[(crc ^ typeBytes[i]) & 0xff] ^ (crc >>> 8);
  }
  for (let i = 0; i < dataBytes.length; i++) {
    crc = CRC32_TABLE[(crc ^ dataBytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function adler32Bytes(data) {
  let a = 1;
  let b = 0;
  const MOD = 65521;
  for (let i = 0; i < data.length; i++) {
    a = (a + data[i]) % MOD;
    b = (b + a) % MOD;
  }
  return ((b << 16) | a) >>> 0;
}

function makeChunk(typeStr, dataBytes) {
  const typeBytes = new TextEncoder().encode(typeStr);
  const out = new Uint8Array(12 + dataBytes.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, dataBytes.length, false);
  out.set(typeBytes, 4);
  out.set(dataBytes, 8);
  view.setUint32(8 + dataBytes.length, crc32Bytes(typeBytes, dataBytes), false);
  return out;
}

function encodeZlibStored(rawBytes) {
  const MAX_BLOCK = 65535;
  const blocks = [];
  blocks.push(new Uint8Array([0x78, 0x01])); // CM=8, CINFO=7, valid FCHECK

  let offset = 0;
  do {
    const len = Math.min(MAX_BLOCK, rawBytes.length - offset);
    const isFinal = offset + len >= rawBytes.length;
    const hdr = new Uint8Array(5);
    const nlen = (~len) & 0xffff;
    hdr[0] = isFinal ? 0x01 : 0x00;
    hdr[1] = len & 0xff;
    hdr[2] = (len >>> 8) & 0xff;
    hdr[3] = nlen & 0xff;
    hdr[4] = (nlen >>> 8) & 0xff;
    blocks.push(hdr);
    blocks.push(rawBytes.slice(offset, offset + len));
    offset += len;
  } while (offset < rawBytes.length);

  const trailer = new Uint8Array(4);
  new DataView(trailer.buffer).setUint32(0, adler32Bytes(rawBytes), false);
  blocks.push(trailer);

  const totalLen = blocks.reduce((s, b) => s + b.length, 0);
  const out = new Uint8Array(totalLen);
  let pos = 0;
  for (const b of blocks) {
    out.set(b, pos);
    pos += b.length;
  }
  return out;
}

async function decodeZlib(zlibBytes, maxOutputBytes = Infinity) {
  // Fast zero-dep stored-block decoder
  if (zlibBytes.length >= 7 && (zlibBytes[0] & 0x0f) === 8 && (zlibBytes[2] & 0x06) === 0) {
    try {
      const parts = [];
      let storedTotal = 0;
      let pos = 2;
      let isFinal = false;
      while (!isFinal && pos + 5 <= zlibBytes.length - 4) {
        const bheader = zlibBytes[pos++];
        isFinal = (bheader & 0x01) === 1;
        const btype = (bheader >>> 1) & 0x03;
        if (btype !== 0) throw new Error("Non-stored block");
        const len = zlibBytes[pos] | (zlibBytes[pos + 1] << 8);
        const nlen = zlibBytes[pos + 2] | (zlibBytes[pos + 3] << 8);
        pos += 4;
        if (((len ^ nlen) & 0xffff) !== 0xffff || pos + len > zlibBytes.length - 4) {
          throw new Error("Corrupted stored block lengths");
        }
        parts.push(zlibBytes.slice(pos, pos + len));
        pos += len;
        storedTotal += len;
        if (storedTotal > maxOutputBytes) throw new Error(`Decompressed IDAT exceeds ${maxOutputBytes} bytes`);
      }
      if (isFinal && pos === zlibBytes.length - 4) {
        const total = parts.reduce((s, p) => s + p.length, 0);
        const raw = new Uint8Array(total);
        let off = 0;
        for (const p of parts) {
          raw.set(p, off);
          off += p.length;
        }
        const expectedAdler = new DataView(zlibBytes.buffer, zlibBytes.byteOffset + pos, 4).getUint32(0, false);
        if (adler32Bytes(raw) !== expectedAdler) {
          throw new Error("Zlib Adler-32 checksum mismatch");
        }
        return raw;
      }
    } catch (err) {
      if (err.message !== "Non-stored block") throw err;
    }
  }

  // Fallback to Web Platform / Node DecompressionStream("deflate") if compressed by external PNG encoder
  if (typeof DecompressionStream !== "undefined") {
    // Read incrementally and stop as soon as the output exceeds what the image dimensions allow, so a small
    // file cannot force a huge inflation (decompression bomb).
    const ds = new DecompressionStream("deflate");
    const writer = ds.writable.getWriter();
    writer.write(zlibBytes).catch(() => {});
    writer.close().catch(() => {});
    const reader = ds.readable.getReader();
    const parts = [];
    let total = 0;
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > maxOutputBytes) {
        await reader.cancel().catch(() => {});
        throw new Error(`Decompressed IDAT exceeds ${maxOutputBytes} bytes`);
      }
      parts.push(value);
    }
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) {
      out.set(p, off);
      off += p.length;
    }
    return out;
  }
  throw new Error("Unsupported compressed IDAT stream");
}

function reconstructScanlines(raw, width, height) {
  const rowBytes = width * 4;
  const expected = height * (1 + rowBytes);
  if (raw.length !== expected) {
    throw new Error(`Decompressed PNG scanline size mismatch (${raw.length} vs ${expected})`);
  }
  const rgba = new Uint8Array(height * rowBytes);
  for (let y = 0; y < height; y++) {
    const inStart = y * (1 + rowBytes);
    const filter = raw[inStart];
    if (filter !== 0) {
      throw new Error(`Unsupported PNG scanline filter=${filter}`);
    }
    rgba.set(raw.slice(inStart + 1, inStart + 1 + rowBytes), y * rowBytes);
  }
  return rgba;
}

export function generateProceduralPatternRgba(width = 64, height = 64, seed = 42) {
  const rgba = new Uint8Array(width * height * 4);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const idx = (y * width + x) * 4;
      const inOuter = x >= 4 && x < width - 4 && y >= 4 && y < height - 4;
      const inInner = x >= 14 && x < width - 14 && y >= 14 && y < height - 14;
      rgba[idx] = inInner ? ((x * 5 + seed * 17) & 0xff) : inOuter ? 32 : 12;
      rgba[idx + 1] = inInner ? ((y * 5 + seed * 31) & 0xff) : inOuter ? 185 : 22;
      rgba[idx + 2] = inInner ? (((x ^ y) * 7 + seed * 11) & 0xff) : inOuter ? 245 : 38;
      rgba[idx + 3] = 255;
    }
  }
  return rgba;
}

export function encodePngRgba(width, height, rgba, extraChunks = []) {
  if (!Number.isInteger(width) || !Number.isInteger(height) || width <= 0 || height <= 0) {
    throw new RangeError(`Invalid PNG dimensions ${width}x${height}`);
  }
  if (!(rgba instanceof Uint8Array) || rgba.length !== width * height * 4) {
    throw new RangeError(`Expected RGBA Uint8Array of length ${width * height * 4}`);
  }

  const ihdr = new Uint8Array(13);
  const ihdrView = new DataView(ihdr.buffer);
  ihdrView.setUint32(0, width, false);
  ihdrView.setUint32(4, height, false);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const rowStride = 1 + width * 4;
  const rawScanlines = new Uint8Array(height * rowStride);
  for (let y = 0; y < height; y++) {
    rawScanlines[y * rowStride] = 0; // filter 0 (None)
    rawScanlines.set(rgba.slice(y * width * 4, (y + 1) * width * 4), y * rowStride + 1);
  }

  const idatData = encodeZlibStored(rawScanlines);

  const chunks = [
    PNG_MAGIC,
    makeChunk("IHDR", ihdr),
    makeChunk("IDAT", idatData),
    ...extraChunks.map((c) => makeChunk(c.type, c.data)),
    makeChunk("IEND", new Uint8Array(0)),
  ];

  const totalLen = chunks.reduce((s, c) => s + c.length, 0);
  const out = new Uint8Array(totalLen);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.length;
  }
  return out;
}

export function parsePngChunks(rawBytes) {
  const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  if (bytes.length < 8) throw new Error("Truncated PNG file");
  for (let i = 0; i < 8; i++) {
    if (bytes[i] !== PNG_MAGIC[i]) throw new Error("Invalid PNG magic signature");
  }

  const dec = new TextDecoder();
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const chunks = [];
  let pos = 8;
  let allCrcValid = true;

  while (pos + 12 <= bytes.length) {
    const len = view.getUint32(pos, false);
    const typeBytes = bytes.slice(pos + 4, pos + 8);
    const type = dec.decode(typeBytes);
    const dataStart = pos + 8;
    const dataEnd = dataStart + len;
    if (dataEnd + 4 > bytes.length) throw new Error(`Truncated PNG chunk '${type}'`);

    const data = bytes.slice(dataStart, dataEnd);
    const storedCrc = view.getUint32(dataEnd, false);
    const computedCrc = crc32Bytes(typeBytes, data);
    const crcOk = storedCrc === computedCrc;
    if (!crcOk) allCrcValid = false;

    chunks.push({ type, offset: pos, length: len, data, storedCrc, computedCrc, crcOk });
    pos = dataEnd + 4;
    if (type === "IEND") break;
  }

  return { chunks, allCrcValid, trailingBytes: bytes.length - pos };
}

async function sha256Hex(uint8) {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", uint8);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function toBase64Url(uint8) {
  let bin = "";
  for (let i = 0; i < uint8.length; i++) bin += String.fromCharCode(uint8[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(str) {
  const padded = String(str).replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function canonicalPayloadBytes(payload) {
  const ordered = {
    schema: payload.schema,
    createdAt: payload.createdAt,
    width: payload.width,
    height: payload.height,
    payloadSha256: payload.payloadSha256,
    policyBox: payload.policyBox,
    metadata: payload.metadata,
    parentBoxDigest: payload.parentBoxDigest ?? null,
  };
  return new TextEncoder().encode(JSON.stringify(ordered));
}

export async function generateEd25519KeyPair() {
  return globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
}

export async function createMediaBoundaryBox({
  width = 64,
  height = 64,
  rgba = null,
  policyBox = { immutable: true, maxResolution: [4096, 4096], originRequired: "boundary-box/media/1" },
  metadata = {},
  parentBoxDigest = null,
  keyPair = null,
}) {
  const pixels = rgba || generateProceduralPatternRgba(width, height, 42);
  const kp = keyPair || (await generateEd25519KeyPair());

  const pixelInput = new Uint8Array(8 + pixels.length);
  const pView = new DataView(pixelInput.buffer);
  pView.setUint32(0, width, false);
  pView.setUint32(4, height, false);
  pixelInput.set(pixels, 8);
  const payloadSha256 = await sha256Hex(pixelInput);

  const payload = {
    schema: "boundary-box/media/1",
    createdAt: new Date().toISOString(),
    width,
    height,
    payloadSha256,
    policyBox,
    metadata,
    parentBoxDigest: parentBoxDigest ?? null,
  };

  const payloadBytes = canonicalPayloadBytes(payload);
  const boxDigest = await sha256Hex(payloadBytes);
  const sigBuf = await globalThis.crypto.subtle.sign({ name: "Ed25519" }, kp.privateKey, payloadBytes);
  const publicKeyJwk = await globalThis.crypto.subtle.exportKey("jwk", kp.publicKey);

  const bbOxEnvelope = {
    schema: "boundary-box/media/1",
    boxDigest,
    payload,
    publicKeyJwk,
    signatureB64u: toBase64Url(new Uint8Array(sigBuf)),
  };

  const bbOxBytes = new TextEncoder().encode(JSON.stringify(bbOxEnvelope));
  const pngBytes = encodePngRgba(width, height, pixels, [{ type: "bbOx", data: bbOxBytes }]);

  return {
    pngBytes,
    rgba: pixels,
    manifest: bbOxEnvelope,
    boxDigest,
    publicKeyJwk,
    keyPair: kp,
  };
}

// Chunks a Media Boundary Box may contain. Anything else (tEXt, iTXt, …) is not covered by the signature.
const MEDIA_BOX_CHUNKS = new Set(["IHDR", "IDAT", "bbOx", "IEND"]);
const DEFAULT_MAX_PIXELS = 4096 * 4096;

function mediaVerifyOptions(arg) {
  if (arg && typeof arg === "object" && !Array.isArray(arg) && !("kty" in arg)) return arg;
  return { expectedPublicKeys: arg };
}

/**
 * Verifies a Media Boundary Box PNG.
 *
 * Second argument: the public key(s) the CALLER trusts — a JWK, a 64-hex raw key, an SPKI base64 string, or an
 * array of these — or an options object `{ expectedPublicKeys, maxPixels }`.
 *
 * `integrityOk`: the file is internally consistent (CRCs, exact chunk layout, no data after IEND, pixels match
 * the signed hash, signature valid under the key in the file, key not small-order).
 * `trusted`: that key is one of the caller's keys.
 * `ok` = integrityOk && trusted. With no expected key, `ok` is false and `violations` contains NO_TRUSTED_KEY:
 * anyone can make a self-signed file.
 */
export async function verifyMediaBoundaryBox(rawBytes, expectedKeysOrOptions = null) {
  const options = mediaVerifyOptions(expectedKeysOrOptions);
  const maxPixels = options.maxPixels ?? DEFAULT_MAX_PIXELS;
  const violations = [];
  let parsed;
  try {
    parsed = parsePngChunks(rawBytes);
  } catch (err) {
    return {
      ok: false,
      integrityOk: false,
      trusted: false,
      crcValid: false,
      payloadHashMatch: false,
      signatureValid: false,
      manifest: null,
      boxDigest: null,
      publicKeyHex: null,
      violations: [`PNG_PARSE_ERROR: ${err.message}`],
    };
  }

  const crcValid = parsed.allCrcValid;
  if (!crcValid) {
    const bad = parsed.chunks.filter((c) => !c.crcOk).map((c) => c.type);
    violations.push(`CHUNK_CRC32_MISMATCH: ${bad.join(", ")}`);
  }

  // Structure: everything outside the signed pixels must be absent, so nothing unsigned can ride along.
  if (parsed.trailingBytes !== 0) violations.push(`DATA_AFTER_IEND: ${parsed.trailingBytes} byte(s)`);
  if (!parsed.chunks.length || parsed.chunks[parsed.chunks.length - 1].type !== "IEND") violations.push("MISSING_IEND");
  const unsigned = parsed.chunks.filter((c) => !MEDIA_BOX_CHUNKS.has(c.type)).map((c) => c.type);
  if (unsigned.length) violations.push(`UNSIGNED_CHUNK: ${unsigned.join(", ")}`);
  if (parsed.chunks.filter((c) => c.type === "bbOx").length > 1) violations.push("DUPLICATE_BBOX_CHUNK");
  if (parsed.chunks.filter((c) => c.type === "IHDR").length > 1) violations.push("DUPLICATE_IHDR_CHUNK");

  const ihdr = parsed.chunks.find((c) => c.type === "IHDR");
  const bbOx = parsed.chunks.find((c) => c.type === "bbOx");
  const idats = parsed.chunks.filter((c) => c.type === "IDAT");

  if (!ihdr || ihdr.data.length !== 13) violations.push("MISSING_OR_INVALID_IHDR");
  else if (parsed.chunks[0] !== ihdr) violations.push("IHDR_NOT_FIRST");
  if (!bbOx) violations.push("MISSING_BBOX_CHUNK");
  if (!idats.length) violations.push("MISSING_IDAT_CHUNKS");

  let manifest = null;
  let signatureValid = false;
  let payloadHashMatch = false;
  let boxDigest = null;
  let publicKeyHex = null;

  if (bbOx) {
    try {
      manifest = JSON.parse(new TextDecoder().decode(bbOx.data));
    } catch {
      violations.push("CORRUPT_BBOX_JSON");
    }
  }

  if (manifest && manifest.payload) {
    const payloadBytes = canonicalPayloadBytes(manifest.payload);
    boxDigest = await sha256Hex(payloadBytes);
    if (manifest.boxDigest && manifest.boxDigest !== boxDigest) {
      violations.push("BOX_DIGEST_MISMATCH");
    }

    publicKeyHex = ed25519PublicKeyHex(manifest.publicKeyJwk);
    if (!publicKeyHex) {
      violations.push("INVALID_PUBLIC_KEY");
    } else if (isSmallOrderKey(publicKeyHex)) {
      violations.push("SMALL_ORDER_PUBLIC_KEY");
    } else {
      try {
        const pubKey = await globalThis.crypto.subtle.importKey(
          "jwk",
          { kty: "OKP", crv: "Ed25519", x: manifest.publicKeyJwk.x },
          { name: "Ed25519" },
          true,
          ["verify"],
        );
        signatureValid = await globalThis.crypto.subtle.verify(
          { name: "Ed25519" },
          pubKey,
          fromBase64Url(manifest.signatureB64u || ""),
          payloadBytes,
        );
        if (!signatureValid) violations.push("ED25519_SIGNATURE_INVALID");
      } catch (err) {
        violations.push(`ED25519_VERIFY_ERROR: ${err.message}`);
      }
    }
  }

  if (ihdr && ihdr.data.length === 13 && idats.length > 0 && manifest?.payload) {
    try {
      const ihdrView = new DataView(ihdr.data.buffer, ihdr.data.byteOffset, 13);
      const width = ihdrView.getUint32(0, false);
      const height = ihdrView.getUint32(4, false);
      // Only 8-bit RGBA, compression 0, filter method 0, no interlace is produced or decoded here.
      if (ihdr.data[8] !== 8 || ihdr.data[9] !== 6 || ihdr.data[10] !== 0 || ihdr.data[11] !== 0 || ihdr.data[12] !== 0) {
        throw new Error(`Unsupported IHDR format bytes ${Array.from(ihdr.data.slice(8)).join(",")}`);
      }
      if (width < 1 || height < 1 || width * height > maxPixels) {
        throw new Error(`Image ${width}x${height} outside the allowed size (maxPixels=${maxPixels})`);
      }

      const idatTotal = idats.reduce((s, c) => s + c.data.length, 0);
      const compressed = new Uint8Array(idatTotal);
      let pos = 0;
      for (const c of idats) {
        compressed.set(c.data, pos);
        pos += c.data.length;
      }

      const scanlines = await decodeZlib(compressed, height * (1 + width * 4));
      const pixels = reconstructScanlines(scanlines, width, height);
      const pixelInput = new Uint8Array(8 + pixels.length);
      const pView = new DataView(pixelInput.buffer);
      pView.setUint32(0, width, false);
      pView.setUint32(4, height, false);
      pixelInput.set(pixels, 8);

      const recomputedSha = await sha256Hex(pixelInput);
      payloadHashMatch =
        recomputedSha === manifest.payload.payloadSha256 &&
        width === manifest.payload.width &&
        height === manifest.payload.height;
      if (!payloadHashMatch) violations.push("PIXEL_PAYLOAD_SHA256_MISMATCH");
    } catch (err) {
      violations.push(`IDAT_DECODE_ERROR: ${err.message}`);
    }
  }

  const integrityOk = crcValid && payloadHashMatch && signatureValid && violations.length === 0;

  const keys = trustedEd25519Keys(options.expectedPublicKeys);
  let trusted = false;
  if (keys === null) violations.push("NO_TRUSTED_KEY: pass the expected public key(s); the key in the file proves nothing");
  else if (!publicKeyHex || !keys.has(publicKeyHex)) violations.push("UNTRUSTED_PUBLIC_KEY");
  else trusted = signatureValid;

  return {
    ok: integrityOk && trusted,
    integrityOk,
    trusted,
    crcValid,
    payloadHashMatch,
    signatureValid,
    manifest,
    boxDigest,
    publicKeyHex,
    chunks: parsed.chunks.map((c) => ({ type: c.type, length: c.length, crcOk: c.crcOk })),
    violations,
  };
}

/**
 * Creates a child box whose payload links to the parent's box digest.
 * `childOptions.expectedParentPublicKeys`: when given, the parent must verify as trusted under those keys;
 * otherwise only the parent's integrity is required (the lineage link is a hash, not a trust statement).
 */
export async function deriveChildMediaBox(parentPngBytes, childOptions = {}) {
  const parentCheck = await verifyMediaBoundaryBox(parentPngBytes, {
    expectedPublicKeys: childOptions.expectedParentPublicKeys ?? null,
  });
  const parentAccepted = childOptions.expectedParentPublicKeys != null ? parentCheck.ok : parentCheck.integrityOk;
  if (!parentAccepted) {
    throw new Error(`Cannot derive child from invalid parent Media Boundary Box: ${parentCheck.violations.join("; ")}`);
  }

  const width = childOptions.width ?? parentCheck.manifest.payload.width;
  const height = childOptions.height ?? parentCheck.manifest.payload.height;
  const rgba = childOptions.rgba ?? generateProceduralPatternRgba(width, height, 99);

  return createMediaBoundaryBox({
    width,
    height,
    rgba,
    policyBox: childOptions.policyBox ?? parentCheck.manifest.payload.policyBox,
    metadata: {
      derivedFrom: parentCheck.manifest.payload.metadata?.label || "parent-media-box",
      generation: (parentCheck.manifest.payload.metadata?.generation ?? 0) + 1,
      ...(childOptions.metadata || {}),
    },
    parentBoxDigest: parentCheck.boxDigest,
    keyPair: childOptions.keyPair || null,
  });
}
