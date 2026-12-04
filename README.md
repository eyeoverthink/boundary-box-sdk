# Boundary Box SDK (`v1.0.0`)

[![CI](https://github.com/eyeoverthink/boundary-box-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/eyeoverthink/boundary-box-sdk/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Zero-dependency multi-layer Boundary Box SDK, formal theory specification, and 100% offline visual workbench** treating containment as intrinsic artifact geometry $B = (D, M, C, E, H)$ across bytes, Unicode, opcodes/ASM, WebAssembly binaries, interval arithmetic & framed structs, CSS rules, and self-contained immutable PNG media containers.

- **Live 100% Offline 6-Tab Workbench:** https://eyeoverthink.github.io/boundary-box-sdk/
- **Formal Theory & Hypotheses H1–H5:** [THEORY.md](THEORY.md)
- **Repository:** https://github.com/eyeoverthink/boundary-box-sdk (`v1.0.0`, Apache-2.0)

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

---

## Quick Start

```bash
npm test
```

## GitHub Pages deployment

Before deploying, enable GitHub Pages in the repository's **Settings → Pages** and select **GitHub Actions** as the build and deployment source. The workflow publishes `docs/` when it or the workflow changes on `main`; it can also be run manually from **Actions → Deploy GitHub Pages → Run workflow**. If `actions/configure-pages` reports "Get Pages site failed", check the Pages settings and rerun the workflow.

## License

Apache-2.0 — see [LICENSE](LICENSE).
