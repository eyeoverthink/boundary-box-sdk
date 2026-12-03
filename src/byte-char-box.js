/**
 * Byte & Unicode Character Boundary Boxes (H1)
 * O(1) 256-bit byte membership bitmaps + sorted Unicode codepoint intervals.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

export class ByteMaskBox {
  constructor(name = "ByteMaskBox") {
    this.name = name;
    this.words = new Uint32Array(8);
  }

  static fromBytes(bytes, name = "ByteMaskBox") {
    const box = new ByteMaskBox(name);
    for (const b of bytes) box.allowByte(b);
    return box;
  }

  allowByte(byte) {
    if (!Number.isInteger(byte) || byte < 0 || byte > 255) {
      throw new RangeError(`Byte out of bounds 0x00..0xFF: ${byte}`);
    }
    this.words[byte >>> 5] |= 1 << (byte & 31);
    return this;
  }

  denyByte(byte) {
    if (!Number.isInteger(byte) || byte < 0 || byte > 255) {
      throw new RangeError(`Byte out of bounds 0x00..0xFF: ${byte}`);
    }
    this.words[byte >>> 5] &= ~(1 << (byte & 31));
    return this;
  }

  allowRange(lo, hi) {
    if (!Number.isInteger(lo) || !Number.isInteger(hi) || lo < 0 || hi > 255 || lo > hi) {
      throw new RangeError(`Invalid byte range [${lo}, ${hi}]`);
    }
    for (let b = lo; b <= hi; b++) this.allowByte(b);
    return this;
  }

  denyRange(lo, hi) {
    if (!Number.isInteger(lo) || !Number.isInteger(hi) || lo < 0 || hi > 255 || lo > hi) {
      throw new RangeError(`Invalid byte range [${lo}, ${hi}]`);
    }
    for (let b = lo; b <= hi; b++) this.denyByte(b);
    return this;
  }

  contains(byte) {
    if (!Number.isInteger(byte) || byte < 0 || byte > 255) return false;
    return ((this.words[byte >>> 5] >>> (byte & 31)) & 1) === 1;
  }

  allowedCount() {
    let total = 0;
    for (let b = 0; b < 256; b++) {
      if (this.contains(b)) total += 1;
    }
    return total;
  }

  clone(name = this.name) {
    const copy = new ByteMaskBox(name);
    copy.words.set(this.words);
    return copy;
  }

  intersect(other, name = `${this.name}∩${other.name}`) {
    const out = new ByteMaskBox(name);
    for (let i = 0; i < 8; i++) out.words[i] = this.words[i] & other.words[i];
    return out;
  }

  union(other, name = `${this.name}∪${other.name}`) {
    const out = new ByteMaskBox(name);
    for (let i = 0; i < 8; i++) out.words[i] = this.words[i] | other.words[i];
    return out;
  }

  isSubsetOf(other) {
    for (let i = 0; i < 8; i++) {
      if ((this.words[i] & ~other.words[i]) !== 0) return false;
    }
    return true;
  }

  toHexMask() {
    return Array.from(this.words, (w) => (w >>> 0).toString(16).padStart(8, "0")).join("");
  }

  auditBytes(data) {
    const bytes = data instanceof Uint8Array ? data : new TextEncoder().encode(String(data));
    const violations = [];
    for (let i = 0; i < bytes.length; i++) {
      const b = bytes[i];
      if (!this.contains(b)) {
        violations.push({
          offset: i,
          byte: b,
          hex: `0x${b.toString(16).toUpperCase().padStart(2, "0")}`,
        });
      }
    }
    return {
      ok: violations.length === 0,
      boxName: this.name,
      length: bytes.length,
      violationCount: violations.length,
      violations,
    };
  }
}

export const ASCII_PRINTABLE = new ByteMaskBox("ASCII_PRINTABLE")
  .allowRange(0x20, 0x7e)
  .allowByte(0x09)
  .allowByte(0x0a)
  .allowByte(0x0d);

export const HEX_BYTES = new ByteMaskBox("HEX_BYTES")
  .allowRange(0x30, 0x39)
  .allowRange(0x41, 0x46)
  .allowRange(0x61, 0x66);

function normalizeRanges(ranges) {
  if (!ranges.length) return [];
  const sorted = ranges
    .map(([lo, hi]) => [Math.max(0, lo | 0), Math.min(0x10ffff, hi | 0)])
    .filter(([lo, hi]) => lo <= hi)
    .sort((a, b) => a[0] - b[0]);
  const merged = [sorted[0]];
  for (let i = 1; i < sorted.length; i++) {
    const prev = merged[merged.length - 1];
    const [lo, hi] = sorted[i];
    if (lo <= prev[1] + 1) {
      prev[1] = Math.max(prev[1], hi);
    } else {
      merged.push([lo, hi]);
    }
  }
  return merged;
}

export class UnicodeRangeBox {
  constructor(name = "UnicodeRangeBox", initialRanges = []) {
    this.name = name;
    this.ranges = normalizeRanges(initialRanges);
  }

  allowRange(lo, hi) {
    this.ranges = normalizeRanges([...this.ranges, [lo, hi]]);
    return this;
  }

  excludeRange(lo, hi) {
    const next = [];
    for (const [rLo, rHi] of this.ranges) {
      if (hi < rLo || lo > rHi) {
        next.push([rLo, rHi]);
      } else {
        if (rLo < lo) next.push([rLo, lo - 1]);
        if (rHi > hi) next.push([hi + 1, rHi]);
      }
    }
    this.ranges = next;
    return this;
  }

  contains(codePoint) {
    let left = 0;
    let right = this.ranges.length - 1;
    while (left <= right) {
      const mid = (left + right) >>> 1;
      const [lo, hi] = this.ranges[mid];
      if (codePoint < lo) right = mid - 1;
      else if (codePoint > hi) left = mid + 1;
      else return true;
    }
    return false;
  }

  auditString(str) {
    const text = String(str);
    const violations = [];
    let cpCount = 0;
    for (let i = 0; i < text.length; ) {
      const cp = text.codePointAt(i);
      const step = cp > 0xffff ? 2 : 1;
      if (!this.contains(cp)) {
        violations.push({
          utf16Offset: i,
          codePointIndex: cpCount,
          codePoint: cp,
          hex: `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`,
          category: classifyDisallowed(cp),
        });
      }
      i += step;
      cpCount += 1;
    }
    return {
      ok: violations.length === 0,
      boxName: this.name,
      codePoints: cpCount,
      violationCount: violations.length,
      violations,
    };
  }
}

function classifyDisallowed(cp) {
  if ((cp >= 0x200b && cp <= 0x200f) || cp === 0xfeff) return "ZERO_WIDTH_STEGO";
  if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) return "BIDI_OVERRIDE";
  if ((cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef)) return "VARIATION_SELECTOR";
  if (cp >= 0xe0000 && cp <= 0xe007f) return "UNICODE_TAG";
  if (cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f)) return "CONTROL_CHAR";
  return "OUT_OF_RANGE";
}

export const SAFE_TEXT_NO_STEGO = new UnicodeRangeBox("SAFE_TEXT_NO_STEGO", [
  [0x0009, 0x000a],
  [0x000d, 0x000d],
  [0x0020, 0x007e],
  [0x00a0, 0xd7ff],
  [0xe000, 0xfffd],
  [0x10000, 0x10ffff],
])
  .excludeRange(0x200b, 0x200f)
  .excludeRange(0x202a, 0x202e)
  .excludeRange(0x2066, 0x2069)
  .excludeRange(0xfe00, 0xfe0f)
  .excludeRange(0xfeff, 0xfeff)
  .excludeRange(0xe0000, 0xe007f)
  .excludeRange(0xe0100, 0xe01ef);
