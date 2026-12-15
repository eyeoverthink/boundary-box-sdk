<!-- status-badge:start -->
[![Status: Maintained](https://img.shields.io/badge/status-Maintained-blue)](#current-status-dec-14-2026)
<!-- status-badge:end -->

# Boundary Box SDK (`v3.0.0`)

[![CI](https://github.com/eyeoverthink/boundary-box-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/eyeoverthink/boundary-box-sdk/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Zero-dependency multi-layer Boundary Box SDK, formal theory specification, and 100% offline visual workbench** treating containment as intrinsic artifact geometry $B = (D, M, C, E, H)$ across bytes, Unicode, opcodes/ASM, WebAssembly binaries, interval arithmetic & framed structs, CSS rules, immutable PNG media containers, **3-Layer RFC 6962 ECS Merkle Binding + 2-bit DNA Codec**, and **Authenticated AES-256-GCM State Capsules + 9-State TruthLedger**.

<!-- status-2026-12-14:start -->
## Current status (Dec 14, 2026)

- **What it is:** A zero-dependency Boundary Box SDK with formal theory, a WASM verifier and PNG media containers (v3.0.0).
- **Live / maintained:** Live and maintained: https://eyeoverthink.github.io/boundary-box-sdk/
- **Just merged:** #1, README section on setting up GitHub Pages deployment.
- **Open PRs pending:** None.
<!-- status-2026-12-14:end -->

- **Live 100% Offline 7-Tab Workbench:** https://eyeoverthink.github.io/boundary-box-sdk/
- **Companion Full-Screen Studio:** https://eyeoverthink.github.io/ecs-data-security-studio/
- **Formal Theory & Hypotheses H1–H7:** [THEORY.md](THEORY.md)
- **Repository:** https://github.com/eyeoverthink/boundary-box-sdk (`v3.0.0`, Apache-2.0)

---

## Architecture & Modules (`0` External Runtime Dependencies)

| Layer | Module | Core Primitives |
| --- | --- | --- |
| **Bytes (`0x00..0xFF`) & Chars** | [`src/byte-char-box.js`](src/byte-char-box.js) | `ByteMaskBox` (32-byte `Uint32Array(8)` 256-bit bitmap, `intersect`/`union`/`isSubsetOf`), `UnicodeRangeBox`, `SAFE_TEXT_NO_STEGO` |
| **Opcodes & ASM Static Verifier** | [`src/opcode-asm-box.js`](src/opcode-asm-box.js) | `PURE_MATH_BOX` / `MEMORY_SANDBOX_BOX` / `FULL_BOX`, `assembleBoxed()`, eBPF-style `verifyAsmBox()`, fail-closed `runBoxedAsm()` |
| **WASM Compiler & Box Verifier** | [`src/wasm-box.js`](src/wasm-box.js) | `compileExprToWasm()` (pure-JS LEB128 emitter + `"boundary.box"` custom section), pre-instantiation `inspectWasmBinary()` / `verifyWasmBox()`, `instantiateBoxedWasm()` |
| **Functions & Framed Structs** | [`src/interval-ds-box.js`](src/interval-ds-box.js) | `IntervalBox`, `evaluateExpressionBox()` (fails closed if divisor contains `0`), `FramedBoxStruct` (`FBOX` + SHA-256 footer) |
| **CSS Containment** | [`src/css-box.js`](src/css-box.js) | `auditCssBox()` blocking external `url(...)`, `@import`, attribute-probe selectors (`^=`, `*=`, `$=`), `z-index` escapes, and missing `contain` |
| **Immutable Media Box (PNG + `bbOx`)** | [`src/media-box.js`](src/media-box.js) | ISO 15948 PNG encoder (`encodePngRgba`) + ancillary `bbOx` chunk (pixel SHA-256, `policyBox`, `parentBoxDigest`, WebCrypto **Ed25519**) |
| **ECS Rigidbody + DNA + 3-Layer Merkle (`v2.0`)** | [`src/ecs-merkle-box.js`](src/ecs-merkle-box.js) | `packCharsAndDwords()`, deterministic `EcsRigidbodyArena`, 2-bit `ATGC` DNA codec & `analyzeDna()`, 3-Layer RFC 6962 Merkle Tree + Ed25519 seal & branch diff |
| **Encrypted Capsule & TruthLedger (`v2.0`)** | [`src/encrypted-box.js`](src/encrypted-box.js) | `encryptBoxSnapshot()` / `decryptBoxSnapshot()` (`PBKDF2 >= 210,000` + `AES-256-GCM` + gzip + SHA-256), 9-State `TruthLedger` |

---

## Changes in v3.0.0 (breaking)

From the 2026-12-04 review. Each item has a regression test in `test/review-2026-12-04.test.js`.

- **Signatures are trusted only under a key you pass.** `verifyMediaBoundaryBox(png, keyOrKeys | { expectedPublicKeys })` and `verifyEcsMerkleBundle(bundle, leaves?, { expectedPublicKeys })` accept a 64-hex raw key, an SPKI base64 string, a JWK, or an array. With no key, `ok` is `false` and `trusted` is `false`; `integrityOk` still reports whether the artifact is internally consistent. Small-order Ed25519 keys (which let anyone "sign" without a private key under WebCrypto) are always refused.
- **Media PNGs** must contain only `IHDR`, `IDAT`, `bbOx`, `IEND`, with nothing after `IEND`; decompression stops at the size the image dimensions allow. `deriveChildMediaBox` keeps the parent's label and generation and takes `expectedParentPublicKeys`.
- **ASM verifier** checks the opcode the VM executes (`op`), reports a `byte` that disagrees and unknown opcodes as violations, and `runBoxedAsm` executes the exact copy it verified.
- **WASM verifier** requires a declared memory maximum, parses every import kind (imported memories are checked), and runs `WebAssembly.validate`. It still does not bound run time.
- **Intervals** round outward by one ulp, so the exact result stays inside.
- **Framed records** keep a `__proto__` field as an own property and reject duplicate fields; pass `{ hmacKey }` to `encodeFramedBox` / `verifyFramedBox` for a keyed footer (`authenticated: true`). The unkeyed footer only detects accidental corruption.
- **CSS auditor** decodes CSS escapes first and also checks `image-set()` / `src()` strings and unquoted attribute probes. It is still a regex lint, not a parser.
- **Capsules** refuse PBKDF2 iteration counts above `MAX_PBKDF2_ITERATIONS` (2,000,000).
- **TruthLedger** requires evidence for `VERIFIED_*` and `CONTRADICTED`.
- `index.d.ts` declares every export.

## Quick Start

```bash
npm install @eyeoverthink/boundary-box-sdk
npm test
```

## GitHub Pages deployment

Before deploying, enable GitHub Pages in the repository's **Settings → Pages** and select **GitHub Actions** as the build and deployment source. The workflow publishes `docs/` when it or the workflow changes on `main`; it can also be run manually from **Actions → Deploy GitHub Pages → Run workflow**. If `actions/configure-pages` reports "Get Pages site failed", check the Pages settings and rerun the workflow.

## License

Apache-2.0 — see [LICENSE](LICENSE).
