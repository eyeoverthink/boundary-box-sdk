/**
 * Interval Arithmetic Function Boxes & Length-Prefixed Framed Data Structures (H4)
 *
 * SPDX-License-Identifier: Apache-2.0
 */

import { parseExprAst } from "./wasm-box.js";

export class IntervalViolationError extends Error {
  constructor(code, message) {
    super(`[IntervalBox:${code}] ${message}`);
    this.name = "IntervalViolationError";
    this.code = code;
  }
}

export class IntervalBox {
  constructor(lo, hi) {
    if (!Number.isFinite(lo) || !Number.isFinite(hi) || lo > hi) {
      throw new IntervalViolationError("INVALID_INTERVAL", `Invalid closed interval [${lo}, ${hi}]`);
    }
    this.lo = lo;
    this.hi = hi;
  }

  static point(v) {
    return new IntervalBox(v, v);
  }

  contains(v) {
    return v >= this.lo && v <= this.hi;
  }

  add(other) {
    return new IntervalBox(this.lo + other.lo, this.hi + other.hi);
  }

  sub(other) {
    return new IntervalBox(this.lo - other.hi, this.hi - other.lo);
  }

  neg() {
    return new IntervalBox(-this.hi, -this.lo);
  }

  mul(other) {
    const prods = [
      this.lo * other.lo,
      this.lo * other.hi,
      this.hi * other.lo,
      this.hi * other.hi,
    ];
    return new IntervalBox(Math.min(...prods), Math.max(...prods));
  }

  div(other) {
    if (other.lo <= 0 && other.hi >= 0) {
      throw new IntervalViolationError(
        "DIVISOR_CONTAINS_ZERO",
        `Divisor interval [${other.lo}, ${other.hi}] straddles 0 (fail-closed)`,
      );
    }
    const quots = [
      this.lo / other.lo,
      this.lo / other.hi,
      this.hi / other.lo,
      this.hi / other.hi,
    ];
    return new IntervalBox(Math.min(...quots), Math.max(...quots));
  }

  abs() {
    if (this.lo >= 0) return new IntervalBox(this.lo, this.hi);
    if (this.hi <= 0) return new IntervalBox(-this.hi, -this.lo);
    return new IntervalBox(0, Math.max(-this.lo, this.hi));
  }

  sqrt() {
    if (this.lo < 0) {
      throw new IntervalViolationError(
        "SQRT_NEGATIVE_INTERVAL",
        `sqrt domain interval [${this.lo}, ${this.hi}] enters negative values`,
      );
    }
    return new IntervalBox(Math.sqrt(this.lo), Math.sqrt(this.hi));
  }

  min(other) {
    return new IntervalBox(Math.min(this.lo, other.lo), Math.min(this.hi, other.hi));
  }

  max(other) {
    return new IntervalBox(Math.max(this.lo, other.lo), Math.max(this.hi, other.hi));
  }

  clamp(loBound, hiBound) {
    return new IntervalBox(
      Math.min(hiBound, Math.max(loBound, this.lo)),
      Math.min(hiBound, Math.max(loBound, this.hi)),
    );
  }
}

export function evaluateExpressionBox(expr, envIntervals = {}) {
  const ast = parseExprAst(expr);
  function evalNode(node) {
    switch (node.kind) {
      case "num":
        return IntervalBox.point(node.value);
      case "var": {
        const iv = envIntervals[node.name];
        if (!iv) throw new IntervalViolationError("MISSING_VAR", `No interval bound provided for '${node.name}'`);
        return iv instanceof IntervalBox ? iv : new IntervalBox(iv[0], iv[1]);
      }
      case "unary":
        return evalNode(node.arg).neg();
      case "bin": {
        const l = evalNode(node.left);
        const r = evalNode(node.right);
        if (node.op === "+") return l.add(r);
        if (node.op === "-") return l.sub(r);
        if (node.op === "*") return l.mul(r);
        if (node.op === "/") return l.div(r);
        throw new Error(`Unknown op ${node.op}`);
      }
      case "call": {
        const args = node.args.map(evalNode);
        if (node.name === "abs") return args[0].abs();
        if (node.name === "sqrt") return args[0].sqrt();
        if (node.name === "min") return args[0].min(args[1]);
        if (node.name === "max") return args[0].max(args[1]);
        throw new Error(`Unsupported function ${node.name}`);
      }
    }
  }
  return evalNode(ast);
}

const FBOX_MAGIC = [0x46, 0x42, 0x4f, 0x58]; // "FBOX"

async function sha256Bytes(uint8) {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", uint8);
  return new Uint8Array(digest);
}

/**
 * Encode a length-prefixed immutable binary structure with SHA-256 integrity footer.
 */
export async function encodeFramedBox(fieldsObject) {
  const entries = Object.entries(fieldsObject);
  const enc = new TextEncoder();
  const chunks = [];

  // Header: 4B magic + 2B version(1) + 2B fieldCount
  const header = new Uint8Array(8);
  header.set(FBOX_MAGIC, 0);
  const hView = new DataView(header.buffer);
  hView.setUint16(4, 1, false);
  hView.setUint16(6, entries.length, false);
  chunks.push(header);

  for (const [key, val] of entries) {
    const kBytes = enc.encode(key);
    const vBytes = enc.encode(JSON.stringify(val));
    const rec = new Uint8Array(2 + kBytes.length + 4 + vBytes.length);
    const rView = new DataView(rec.buffer);
    rView.setUint16(0, kBytes.length, false);
    rec.set(kBytes, 2);
    rView.setUint32(2 + kBytes.length, vBytes.length, false);
    rec.set(vBytes, 6 + kBytes.length);
    chunks.push(rec);
  }

  const bodyLen = chunks.reduce((s, c) => s + c.length, 0);
  const body = new Uint8Array(bodyLen);
  let pos = 0;
  for (const c of chunks) {
    body.set(c, pos);
    pos += c.length;
  }
  const digest = await sha256Bytes(body);
  const full = new Uint8Array(bodyLen + 32);
  full.set(body, 0);
  full.set(digest, bodyLen);
  return full;
}

export function decodeFramedBox(rawBytes) {
  const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  if (bytes.length < 40) throw new Error("Truncated FBOX frame");
  for (let i = 0; i < 4; i++) {
    if (bytes[i] !== FBOX_MAGIC[i]) throw new Error("Invalid FBOX magic header");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const version = view.getUint16(4, false);
  const fieldCount = view.getUint16(6, false);
  const dec = new TextDecoder();

  let pos = 8;
  const bodyEnd = bytes.length - 32;
  const fields = {};
  for (let i = 0; i < fieldCount; i++) {
    if (pos + 2 > bodyEnd) throw new Error("Corrupted FBOX key length");
    const kLen = view.getUint16(pos, false);
    pos += 2;
    if (pos + kLen + 4 > bodyEnd) throw new Error("Corrupted FBOX record bounds");
    const key = dec.decode(bytes.slice(pos, pos + kLen));
    pos += kLen;
    const vLen = view.getUint32(pos, false);
    pos += 4;
    if (pos + vLen > bodyEnd) throw new Error("Corrupted FBOX value bounds");
    const val = JSON.parse(dec.decode(bytes.slice(pos, pos + vLen)));
    pos += vLen;
    fields[key] = val;
  }
  if (pos !== bodyEnd) throw new Error("Trailing unframed bytes before SHA-256 footer");

  return {
    version,
    fieldCount,
    fields,
    bodyBytes: bytes.slice(0, bodyEnd),
    footerSha256Hex: Array.from(bytes.slice(bodyEnd), (b) => b.toString(16).padStart(2, "0")).join(""),
  };
}

export async function verifyFramedBox(rawBytes, invariantFn = null) {
  try {
    const decoded = decodeFramedBox(rawBytes);
    const recomputed = await sha256Bytes(decoded.bodyBytes);
    const recomputedHex = Array.from(recomputed, (b) => b.toString(16).padStart(2, "0")).join("");
    if (recomputedHex !== decoded.footerSha256Hex) {
      return { ok: false, code: "SHA256_MISMATCH", decoded };
    }
    if (invariantFn && !invariantFn(decoded.fields)) {
      return { ok: false, code: "INVARIANT_VIOLATED", decoded };
    }
    return { ok: true, code: "VALID", decoded };
  } catch (err) {
    return { ok: false, code: "FRAME_DECODE_ERROR", error: err.message };
  }
}
