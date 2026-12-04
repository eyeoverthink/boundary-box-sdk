// Regression tests for the 2026-12-04 review findings (one block per finding).
import test from "node:test";
import assert from "node:assert/strict";
import {
  PURE_MATH_BOX,
  MEMORY_SANDBOX_BOX,
  assembleBoxed,
  verifyAsmBox,
  runBoxedAsm,
  compileExprToWasm,
  verifyWasmBox,
  inspectWasmBinary,
  instantiateBoxedWasm,
  evaluateExpressionBox,
  IntervalBox,
  encodeFramedBox,
  decodeFramedBox,
  verifyFramedBox,
  auditCssBox,
  encodePngRgba,
  createMediaBoundaryBox,
  verifyMediaBoundaryBox,
  deriveChildMediaBox,
  buildEcsMerkleTree,
  sealEcsMerkleBundle,
  verifyEcsMerkleBundle,
  encryptBoxSnapshot,
  decryptBoxSnapshot,
  MAX_PBKDF2_ITERATIONS,
  TruthLedger,
  isSmallOrderKey,
  ed25519PublicKeyHex,
} from "../src/index.js";

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const b64 = (u8) => Buffer.from(u8).toString("base64");
const b64u = (u8) => Buffer.from(u8).toString("base64url");

// Small-order key (identity point) + signature R = identity, S = 0: WebCrypto accepts it for ANY message.
const ID_PUB = new Uint8Array(32); ID_PUB[0] = 1;
const ZERO_SIG = new Uint8Array(64); ZERO_SIG[0] = 1;
const ID_SPKI_B64 = b64(Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(ID_PUB)]));
const ID_JWK = { kty: "OKP", crv: "Ed25519", x: b64u(ID_PUB) };

test("ASM: capability check uses the executed op; a lying byte or unknown op is a violation", () => {
  const prog = [
    { pc: 0, op: "PUSH", byte: 0x02, arg: 42 },
    { pc: 1, op: "PUSH", byte: 0x02, arg: 0 },
    { pc: 2, op: "M_STORE", byte: 0x00 }, // byte says NOP, VM runs M_STORE
    { pc: 3, op: "HALT", byte: 0x01 },
  ];
  const v = verifyAsmBox(prog, { allowedOpcodes: PURE_MATH_BOX });
  assert.equal(v.ok, false);
  const codes = v.violations.map((x) => x.code);
  assert.ok(codes.includes("OPCODE_CAPABILITY_DENIED"));
  assert.ok(codes.includes("OPCODE_BYTE_MISMATCH"));
  assert.throws(() => runBoxedAsm(prog, { allowedOpcodes: PURE_MATH_BOX }), /ASM_BOX_REJECTED/);

  // Even with no byte field at all, M_STORE is denied under PURE_MATH_BOX.
  const noByte = prog.map(({ byte, ...rest }) => rest);
  assert.equal(verifyAsmBox(noByte, { allowedOpcodes: PURE_MATH_BOX }).ok, false);
  // And allowed where memory is allowed.
  assert.equal(verifyAsmBox(noByte, { allowedOpcodes: MEMORY_SANDBOX_BOX }).ok, true);

  const unknown = verifyAsmBox([{ pc: 0, op: "FOO" }]);
  assert.equal(unknown.ok, false);
  assert.equal(unknown.violations[0].code, "UNKNOWN_OPCODE");

  // Backward-jump policy cannot be skipped by omitting pc.
  const loop = assembleBoxed("start:\nPUSH 1\nPOP\nJMP start");
  const noPc = loop.instructions.map(({ pc, ...rest }) => rest);
  assert.equal(verifyAsmBox(noPc, { allowedOpcodes: PURE_MATH_BOX, allowBackwardJumps: false }).ok, false);
});

test("WASM: memory without a maximum, invalid code and imported memories are refused", async () => {
  const memOnly = Uint8Array.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 5, 3, 1, 0, 1, 7, 10, 1, 6, ...enc.encode("memory"), 2, 0]);
  const v = verifyWasmBox(memOnly, { maxMemoryPages: 1 });
  assert.equal(v.ok, false);
  assert.ok(v.violations.some((x) => x.code === "MEMORY_MAX_REQUIRED"));
  await assert.rejects(() => instantiateBoxedWasm(memOnly, { maxMemoryPages: 1 }), /MEMORY_MAX_REQUIRED/);

  const garbage = Uint8Array.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0, 10, 6, 1, 4, 0, 0xff, 0xfe, 0x0b]);
  const g = verifyWasmBox(garbage);
  assert.equal(g.ok, false);
  assert.ok(g.violations.some((x) => x.code === "INVALID_WASM_MODULE"));

  // Imported memory (env.mem, min 1, no max) followed by an imported function: both parsed correctly.
  const importSec = [
    2, 0, // id, size placeholder
  ];
  const body = [
    2, // two imports
    3, ...enc.encode("env"), 3, ...enc.encode("mem"), 0x02, 0x00, 0x01, // memory, flags 0, min 1
    3, ...enc.encode("env"), 1, ...enc.encode("f"), 0x00, 0x00, // func type 0
  ];
  importSec[1] = body.length;
  const mod = Uint8Array.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 1, 4, 1, 0x60, 0, 0, ...importSec.slice(0, 2), ...body]);
  assert.equal(WebAssembly.validate(mod), true);
  const info = inspectWasmBinary(mod);
  assert.deepEqual(info.imports.map((i) => `${i.module}.${i.field}:${i.kind}`), ["env.mem:2", "env.f:0"]);
  assert.equal(info.memoryLimits[0].imported, true);
  assert.equal(info.memoryLimits[0].maxPages, null);
  const vi = verifyWasmBox(mod, { maxImports: 5 });
  assert.ok(vi.violations.some((x) => x.code === "MEMORY_MAX_REQUIRED"));

  // The package's own compiler output still passes.
  assert.equal(verifyWasmBox(compileExprToWasm("x * y + 1")).ok, true);
});

test("Intervals round outward: the exact sum of the input doubles lies inside the result", () => {
  const exact = (d) => {
    const view = new DataView(new ArrayBuffer(8)); view.setFloat64(0, d);
    const bits = view.getBigUint64(0); const ex = Number((bits >> 52n) & 0x7ffn);
    const man = (bits & ((1n << 52n) - 1n)) | (1n << 52n); const e = ex - 1075;
    return e >= 0 ? [man << BigInt(e), 1n] : [man, 1n << BigInt(-e)];
  };
  const cmp = ([a, b], [c, d]) => (a * d > c * b ? 1 : a * d < c * b ? -1 : 0);
  const add = ([a, b], [c, d]) => [a * d + c * b, b * d];
  const r = evaluateExpressionBox("x + y", { x: [0.1, 0.1], y: [0.2, 0.2] });
  const s = add(exact(0.1), exact(0.2));
  assert.ok(cmp(exact(r.lo), s) <= 0 && cmp(s, exact(r.hi)) <= 0, `exact sum outside [${r.lo}, ${r.hi}]`);
  // sqrt(2) is irrational, so a point result would exclude it.
  const q = new IntervalBox(2, 2).sqrt();
  assert.ok(q.lo < q.hi);
  assert.ok(q.lo * q.lo <= 2 && q.hi * q.hi >= 2);
});

test("Framed records: __proto__ stays an own field; HMAC footer rejects an edit with a recomputed hash", async () => {
  const rec = await encodeFramedBox(JSON.parse('{"__proto__": {"isAdmin": true}, "user": "x"}'));
  const d = decodeFramedBox(rec);
  assert.equal(Object.getPrototypeOf(d.fields), Object.prototype);
  assert.equal(d.fields.isAdmin, undefined);
  assert.ok(Object.prototype.hasOwnProperty.call(d.fields, "__proto__"));

  const key = "frame-secret";
  const keyed = await encodeFramedBox({ amount: 10, to: "alice" }, { hmacKey: key });
  assert.equal((await verifyFramedBox(keyed, null, { hmacKey: key })).authenticated, true);
  const body = Buffer.from(keyed.subarray(0, keyed.length - 32)).toString("latin1").replace('"alice"', '"mallo"');
  const nb = Buffer.from(body, "latin1");
  const forged = new Uint8Array(Buffer.concat([nb, Buffer.from(await subtle.digest("SHA-256", nb))]));
  const v = await verifyFramedBox(forged, null, { hmacKey: key });
  assert.equal(v.ok, false);
  assert.equal(v.code, "HMAC_MISMATCH");
  // Without a key the result says it is not authenticated.
  assert.equal((await verifyFramedBox(forged)).authenticated, false);
});

test("CSS auditor decodes escapes and catches image-set() and unquoted attribute probes", () => {
  const cases = [
    ['a{contain:layout;background:url("\\68ttps://evil.example/x")}', "CSS_URL_EXFIL_DENIED"],
    ['a{contain:layout;background:image-set("https://evil.example/x" 1x)}', "CSS_URL_EXFIL_DENIED"],
    ['@\\69mport "https://evil.example/x.css"; a{contain:layout}', "CSS_IMPORT_DENIED"],
    ["input[value^=a]{contain:layout;background:red}", "CSS_ATTR_PROBE_DENIED"],
    ["a{contain:layout;position:\\66ixed}", "CSS_FIXED_POS_DENIED"],
  ];
  for (const [css, code] of cases) {
    assert.ok(auditCssBox(css).violations.some((v) => v.code === code), `${css} should give ${code}`);
  }
  assert.equal(auditCssBox('.a { contain: content; content: "\\2014"; }').ok, true);
});

test("Media box: trust comes from the caller's key; self-signed and keyless forgeries are refused", async () => {
  const victim = await createMediaBoundaryBox({ width: 16, height: 16, metadata: { label: "original", generation: 5 } });
  const victimHex = ed25519PublicKeyHex(victim.publicKeyJwk);

  const good = await verifyMediaBoundaryBox(victim.pngBytes, { expectedPublicKeys: [victimHex] });
  assert.equal(good.ok, true);
  assert.equal(good.trusted, true);

  const noKey = await verifyMediaBoundaryBox(victim.pngBytes);
  assert.equal(noKey.ok, false);
  assert.equal(noKey.trusted, false);
  assert.equal(noKey.integrityOk, true);
  assert.ok(noKey.violations.some((v) => v.startsWith("NO_TRUSTED_KEY")));

  const attacker = await createMediaBoundaryBox({ width: 16, height: 16, metadata: { label: "original" } });
  const a = await verifyMediaBoundaryBox(attacker.pngBytes, victim.publicKeyJwk);
  assert.equal(a.ok, false);
  assert.ok(a.violations.includes("UNTRUSTED_PUBLIC_KEY"));

  // Keyless forgery with the small-order key, even if a careless caller "pins" that key.
  const rgba = new Uint8Array(8 * 8 * 4).fill(7);
  const pix = new Uint8Array(8 + rgba.length);
  new DataView(pix.buffer).setUint32(0, 8); new DataView(pix.buffer).setUint32(4, 8); pix.set(rgba, 8);
  const payload = { schema: "boundary-box/media/1", createdAt: "2026-12-04T00:00:00.000Z", width: 8, height: 8,
    payloadSha256: Buffer.from(await subtle.digest("SHA-256", pix)).toString("hex"), policyBox: { immutable: true },
    metadata: { label: "forged" }, parentBoxDigest: null };
  const env = { schema: "boundary-box/media/1", payload, publicKeyJwk: ID_JWK, signatureB64u: b64u(ZERO_SIG) };
  const png = encodePngRgba(8, 8, rgba, [{ type: "bbOx", data: enc.encode(JSON.stringify(env)) }]);
  const f = await verifyMediaBoundaryBox(png, ID_JWK);
  assert.equal(f.ok, false);
  assert.equal(f.signatureValid, false);
  assert.ok(f.violations.includes("SMALL_ORDER_PUBLIC_KEY"));
});

test("Media box: unsigned chunks, data after IEND and inflate bombs are refused", async () => {
  const victim = await createMediaBoundaryBox({ width: 16, height: 16 });
  const extra = encodePngRgba(16, 16, victim.rgba, [
    { type: "bbOx", data: enc.encode(JSON.stringify(victim.manifest)) },
    { type: "tEXt", data: enc.encode("Comment\0injected") },
  ]);
  const e1 = await verifyMediaBoundaryBox(extra, victim.publicKeyJwk);
  assert.equal(e1.ok, false);
  assert.ok(e1.violations.some((v) => v.startsWith("UNSIGNED_CHUNK")));
  const tail = new Uint8Array([...victim.pngBytes, ...enc.encode("<script>x</script>")]);
  const e2 = await verifyMediaBoundaryBox(tail, victim.publicKeyJwk);
  assert.equal(e2.ok, false);
  assert.ok(e2.violations.some((v) => v.startsWith("DATA_AFTER_IEND")));

  const zlib = await import("node:zlib");
  const idat = zlib.deflateSync(Buffer.alloc(16 * 1024 * 1024), { level: 9 });
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(16, 0); ihdr.writeUInt32BE(16, 4); ihdr[8] = 8; ihdr[9] = 6;
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const chunk = (t, d) => { const c = Buffer.alloc(12 + d.length); c.writeUInt32BE(d.length, 0); c.write(t, 4, "latin1"); d.copy(c, 8); c.writeUInt32BE(zlib.crc32(Buffer.concat([Buffer.from(t, "latin1"), d])), 8 + d.length); return c; };
  const bomb = Buffer.concat([sig, chunk("IHDR", ihdr), chunk("IDAT", idat), chunk("bbOx", Buffer.from(JSON.stringify(victim.manifest))), chunk("IEND", Buffer.alloc(0))]);
  const m0 = process.memoryUsage().arrayBuffers;
  const b = await verifyMediaBoundaryBox(new Uint8Array(bomb), victim.publicKeyJwk);
  assert.equal(b.ok, false);
  assert.ok(b.violations.some((v) => v.includes("exceeds")));
  assert.ok(process.memoryUsage().arrayBuffers - m0 < 8 * 1024 * 1024, "verifier must stop inflating early");
});

test("deriveChildMediaBox keeps the parent's label and generation", async () => {
  const parent = await createMediaBoundaryBox({ width: 16, height: 16, metadata: { label: "original", generation: 5 } });
  const child = await deriveChildMediaBox(parent.pngBytes, { expectedParentPublicKeys: parent.publicKeyJwk });
  assert.deepEqual(child.manifest.payload.metadata, { derivedFrom: "original", generation: 6 });
  const other = await createMediaBoundaryBox({ width: 16, height: 16 });
  await assert.rejects(() => deriveChildMediaBox(parent.pngBytes, { expectedParentPublicKeys: other.publicKeyJwk }));
});

test("ECS Merkle bundle: caller-pinned key, small-order keys refused, no key = not trusted", async () => {
  const kp = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const pinned = Buffer.from(await subtle.exportKey("raw", kp.publicKey)).toString("hex");
  const real = await sealEcsMerkleBundle({ day: "04", month: "12", year: "2026", code: "real" }, { keyPair: kp });
  assert.equal((await verifyEcsMerkleBundle(real, { expectedPublicKeys: pinned })).ok, true);
  const noKey = await verifyEcsMerkleBundle(real);
  assert.equal(noKey.ok, false);
  assert.equal(noKey.integrityOk, true);
  assert.equal(noKey.error, "NO_TRUSTED_KEY");

  const attacker = await sealEcsMerkleBundle({ code: "attacker" });
  const a = await verifyEcsMerkleBundle(attacker, undefined, { expectedPublicKeys: pinned });
  assert.equal(a.ok, false);
  assert.equal(a.error, "UNTRUSTED_PUBLIC_KEY");

  const tree = await buildEcsMerkleTree({ code: "forged by nobody" });
  const forged = { version: "bbox-ecs-merkle/2", sealedAt: "2026-12-04T00:00:00Z", leavesInput: tree.normalizedLeaves, tree,
    rootHex: tree.layer3Root, signatureB64: b64(ZERO_SIG), publicKeySpkiB64: ID_SPKI_B64 };
  const f = await verifyEcsMerkleBundle(forged, { expectedPublicKeys: Buffer.from(ID_PUB).toString("hex") });
  assert.equal(f.ok, false);
  assert.equal(f.signatureValid, false);
  assert.equal(f.error, "SMALL_ORDER_PUBLIC_KEY");

  const hi = Buffer.from(ID_PUB); hi[31] |= 0x80;
  assert.equal(isSmallOrderKey(hi.toString("hex")), true);
  assert.equal(isSmallOrderKey(pinned), false);
});

test("Capsules refuse attacker-set PBKDF2 iteration counts above the ceiling", async () => {
  const cap = await encryptBoxSnapshot({ a: 1 }, "pw");
  const b = Buffer.from(cap.bytes);
  b.writeUInt32BE(MAX_PBKDF2_ITERATIONS + 1, 6);
  const body = b.subarray(0, b.length - 32);
  Buffer.from(await subtle.digest("SHA-256", body)).copy(b, b.length - 32);
  const t = performance.now();
  const r = await decryptBoxSnapshot(new Uint8Array(b), "pw");
  assert.equal(r.code, "EXCESSIVE_PBKDF2_ITERATIONS");
  assert.ok(performance.now() - t < 50);
  await assert.rejects(() => encryptBoxSnapshot({ a: 1 }, "pw", { iterations: MAX_PBKDF2_ITERATIONS + 1 }), /EXCESSIVE/);
});

test("TruthLedger: verified and contradicted states need evidence", () => {
  const l = new TruthLedger();
  l.record("c1", "the build passes", "CLAIMED");
  assert.throws(() => l.transition("c1", "VERIFIED_BY_EXEC", ""), /EVIDENCE_REQUIRED/);
  assert.throws(() => l.transition("c1", "CONTRADICTED", "   "), /EVIDENCE_REQUIRED/);
  assert.throws(() => l.record("c2", "x", "VERIFIED_BY_TEST"), /EVIDENCE_REQUIRED/);
  assert.equal(l.get("c1").state, "CLAIMED");
  assert.equal(l.transition("c1", "VERIFIED_BY_EXEC", "npm test exit 0").state, "VERIFIED_BY_EXEC");
});
