/**
 * Caller-pinned Ed25519 key handling shared by the media and Merkle verifiers.
 *
 * A signature checked against the key that travels inside the artifact only shows that somebody holds
 * some key. Verifiers therefore take the trusted key(s) from the caller and refuse small-order keys:
 * with a small-order public key, R = identity and S = 0 verify for ANY message under WebCrypto, so a
 * "signature" can be produced without any private key.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

const HEX64 = /^[0-9a-f]{64}$/i;

// The 8 small-order Ed25519 points (and the two non-canonical encodings of 0 and 1), as in libsodium's
// blocklist, compared with the sign bit cleared. Copied from @eyeoverthink/sva-gate src/receipt.js.
const SMALL_ORDER_HEX = Object.freeze([
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
]);

const ED25519_SPKI_PREFIX = "302a300506032b6570032100";

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
  return out;
}

function base64AnyToBytes(str) {
  const s = String(str).replace(/-/g, "+").replace(/_/g, "/");
  const padded = s + "===".slice((s.length + 3) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** True when `pubHex` is not 64 hex chars or is one of the small-order points (sign bit ignored). */
export function isSmallOrderKey(pubHex) {
  const s = String(pubHex || "");
  if (!HEX64.test(s)) return true;
  const lower = s.toLowerCase();
  const lastByte = parseInt(lower.slice(62, 64), 16) & 0x7f;
  const cleared = lower.slice(0, 62) + lastByte.toString(16).padStart(2, "0");
  return SMALL_ORDER_HEX.includes(cleared);
}

/** Raw 32-byte Ed25519 key as lowercase hex from a hex string, a JWK ({kty:"OKP",crv:"Ed25519",x}) or SPKI base64. */
export function ed25519PublicKeyHex(key) {
  try {
    if (key == null) return null;
    if (typeof key === "string") {
      if (HEX64.test(key)) return key.toLowerCase();
      const spki = base64AnyToBytes(key);
      if (spki.length === 44 && bytesToHex(spki.slice(0, 12)) === ED25519_SPKI_PREFIX) {
        return bytesToHex(spki.slice(12));
      }
      return null;
    }
    if (typeof key === "object" && key.kty === "OKP" && key.crv === "Ed25519" && typeof key.x === "string") {
      const raw = base64AnyToBytes(key.x);
      return raw.length === 32 ? bytesToHex(raw) : null;
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Normalises the caller's trusted keys (one key or an array of hex / JWK / SPKI-base64 keys) to a Set of
 * lowercase hex keys with small-order keys removed. Returns null when the caller gave no key at all.
 */
export function trustedEd25519Keys(expectedPublicKeys) {
  if (expectedPublicKeys == null) return null;
  const list = Array.isArray(expectedPublicKeys) ? expectedPublicKeys : [expectedPublicKeys];
  const out = new Set();
  for (const k of list) {
    const hex = ed25519PublicKeyHex(k);
    if (hex && !isSmallOrderKey(hex)) out.add(hex);
  }
  return out;
}
