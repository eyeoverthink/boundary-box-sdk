# Boundary Box Theory: Containment as Intrinsic Geometry

## 1. Core Thesis

Conventional software security treats safety as an **external runtime process**: signature scanners, regex filters, WAFs, or post-hoc linters inspecting untrusted objects from the outside. External filters fail at representation boundaries because:
1. New encodings bypass fixed blocklists (e.g., Unicode variation selectors, split secrets, CSS attribute-selector probes).
2. Side-effects and capabilities remain ambient rather than structurally absent.
3. Provenance metadata stored in sidecar files detaches immediately when media or binaries move across filesystems or HTTP gateways.

**Boundary Box Theory** shifts verification from an *extrinsic filter* to an **intrinsic geometric envelope**. An artifact—whether a byte stream, bytecode basic block, WebAssembly module, numeric function, binary record, CSS stylesheet, or PNG image—is accepted iff it satisfies its declared **5-tuple Boundary Box** before execution or rendering.

---

## 2. Formal 5-Tuple Model

$$B = (D,\ M,\ C,\ E,\ H)$$

| Component | Formal Meaning | Concrete Implementation in `boundary-box-sdk` |
| --- | --- | --- |
| **$D$ — Domain Envelope** | Closed set of admissible values, bytes (`0x00..0xFF`), Unicode codepoints, or input intervals | `ByteMaskBox` (`Uint32Array(8)` 256-bit bitmap), `UnicodeRangeBox` (sorted codepoint intervals), `IntervalBox` (`[lo, hi]`) |
| **$M$ — Memory & Spatial Envelope** | Bounded offset ranges `[base, base + len)`, stack-depth envelope `[min, max]`, CSS `contain` geometry & `z-index` bounds | `FramedBoxStruct` (`FBOX`), ASM stack/local/jump-range checks, WASM `Memory` page caps, `auditCssBox()` |
| **$C$ — Capability Envelope** | Exact subset of allowed opcodes (`0x00..0xFF`), WASM imports, and side-effect channels | `PURE_MATH_BOX` / `MEMORY_SANDBOX_BOX`, `inspectWasmBinary()` pre-instantiation section verifier |
| **$E$ — Effect & Channel Envelope** | Permissible external network/URL/control channels (default: empty $\emptyset$) | `auditCssBox()` blocking external `url(...)`, `@import`, `[attr^="..."]`; `maxImports: 0` in WASM |
| **$H$ — Integrity & Provenance Seal** | Cryptographic digest and signature binding the payload and its Boundary Box inside one self-contained artifact | `FramedBoxStruct` SHA-256 footer, WASM custom `"boundary.box"` section, PNG ancillary `bbOx` chunk + WebCrypto Ed25519 + `parentBoxDigest` |

Any composition of nested boxes $B_{\text{inner}} \sqsubseteq B_{\text{outer}}$ satisfies monotonic containment when:
$$D_{\text{in}} \subseteq D_{\text{out}} \ \land\ M_{\text{in}} \subseteq M_{\text{out}} \ \land\ C_{\text{in}} \subseteq C_{\text{out}} \ \land\ E_{\text{in}} \subseteq E_{\text{out}}$$

---

## 3. Research Hypotheses (H1–H5) & Falsification Criteria

Every claim below is paired with a deterministic test suite in `test/boundary-box.test.js`.

### Hypothesis H1 — Exact 256-Bit Byte Masks & Interval Codepoint Sets Eliminate Steganographic Channels in $O(1)$ per Token Unit
- **Claim:** Representing admissible bytes via a 32-byte (`Uint32Array(8)`) bitmap and admissible Unicode text via sorted disjoint codepoint intervals decides membership in $O(1)$ per byte / $O(\log K)$ per codepoint while structurally excluding Zero-Width (`U+200B..U+200F`, `U+FEFF`), Bidi overrides (`U+202A..U+202E`, `U+2066..U+2069`), Variation Selectors (`U+FE00..U+FE0F`, `U+E0100..U+E01EF`), and Tag characters (`U+E0000..U+E007F`).
- **Falsification:** Fails if any byte outside the bitmap or any Unicode stego carrier passes `auditBytes()` or `auditString()`, or if subset composition `B1.isSubsetOf(B2)` returns `true` when `B1` permits an element denied by `B2`.

### Hypothesis H2 — Static Control-Flow & Opcode-Mask Verification Decides Safety Properties Before Execution
- **Claim:** On bounded basic-block / finite-target assembly (`JMP`/`JZ` within `[0, len]`), abstract interpretation over opcode capability masks (`ByteMaskBox`), abstract stack-depth intervals `[minDepth, maxDepth]`, local-slot bounds, and bounded step ceilings rejects stack underflow, out-of-bounds jumps, and unauthorized memory writes *before* the first instruction runs—strictly faster and more complete than runtime trapping alone.
- **Falsification:** Fails if a program approved by `verifyAsmBox()` under `policy` traps on stack underflow, bad jump, or unauthorized opcode under `runBoxedAsm()`, or if a program violating the policy is marked `ok: true`.

### Hypothesis H3 — Pre-Instantiation Binary Section Parsing Enforces WASM Capability Boxes Prior to VM Loading
- **Claim:** Parsing raw WebAssembly 1.0 LEB128 section headers (`Type=1`, `Import=2`, `Function=3`, `Table=4`, `Memory=5`, `Export=7`, `Start=8`, `Code=10`) before calling `WebAssembly.instantiate()` guarantees zero-import purity (`maxImports === 0`), strict linear-memory page ceilings, absence of implicit `Start` execution, and structural inspection of custom `"boundary.box"` manifests without running untrusted WebAssembly instructions.
- **Falsification:** Fails if an injected `Import` section, oversized `Memory` section, or forbidden `Start` section passes `verifyWasmBox()`, or if valid `compileExprToWasm()` output disagrees with exact floating-point evaluation when executed via `WebAssembly.instantiate()`.

### Hypothesis H4 — Interval Arithmetic & Length-Prefixed Framed Structs Soundly Bound Function Codomains
- **Claim:** Evaluating an arithmetic expression over IEEE-754 closed intervals $[x_{\text{lo}}, x_{\text{hi}}]$ produces an enclosure $[z_{\text{lo}}, z_{\text{hi}}]$ that is sound for every point sample $x \in [x_{\text{lo}}, x_{\text{hi}}]$, and fails closed if $0 \in \text{divisor}$ or $\text{lo} < 0$ inside `sqrt(...)`. Paired with `FramedBoxStruct` (length-prefixed fields + SHA-256 footer), structural invariants and byte boundaries cannot silently drift.
- **Falsification:** Fails if any grid sample $f(x, y)$ falls outside the computed `IntervalBox` `[lo, hi]`, if `div` accepts a divisor straddling zero, or if a 1-byte mutation in a `FramedBoxStruct` passes `verifyFramedBox()`.

### Hypothesis H5 — CSS Exfiltration Blocking & Self-Contained Immutable PNG (`bbOx` + Ed25519) Media Boxes Preserve Provenance Without External Ledgers
- **Claim:**
  1. Pure-JS CSS AST auditing can enforce both layout isolation (`contain`, bounded `z-index`) and data-exfiltration containment (blocking `url(...)`, `@import`, `[attr^="..."]`).
  2. Standard ISO 15948 PNG ancillary chunks (specifically private safe-to-copy-never `bbOx`, lowercase `b` first byte + uppercase/safe-copy discipline) can embed a canonical `boundary-box/media/1` manifest containing pixel SHA-256, Boundary Box policy, `parentBoxDigest`, and an **Ed25519** signature directly inside the image binary—surviving offline transport while failing closed on any 1-byte pixel, chunk-CRC, or manifest mutation.
- **Falsification:** Fails if standard browsers or image decoders reject the minted PNG `<img>`, if deriving a child PNG loses `parentBoxDigest` linkage, or if flipping 1 pixel byte or 1 manifest byte fails to trigger `ok: false` in `verifyMediaBoundaryBox()`.

---

## 4. Evolution Roadmap (Beyond `v1.0.0`)

1. **Nested Composable `bbOx` Chains:** Embed WASM filter kernels directly inside a media `bbOx` manifest so every pixel transformation carries the hashed `.wasm` capability box that produced it.
2. **Proof-Carrying CSS & DOM Components:** Compile UI themes into `FramedBoxStruct` packets with static interval bounds over layout dimensions and colors.
3. **Hardware-Attested Signatures:** Swap ephemeral browser WebCrypto Ed25519 keys with hardware-backed FIDO2 / KMS keys while keeping offline `bbOx` verification 100% unchanged.
