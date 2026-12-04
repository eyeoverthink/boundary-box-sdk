export const VERSION: string;

// ---------------------------------------------------------------- byte-char-box
export class ByteMaskBox {
  readonly name: string;
  readonly words: Uint32Array;
  constructor(name?: string, words?: Uint32Array);
  static fromBytes(bytes: Iterable<number>, name?: string): ByteMaskBox;
  clone(name?: string): ByteMaskBox;
  contains(byteVal: number): boolean;
  allowByte(byteVal: number): this;
  denyByte(byteVal: number): this;
  allowRange(lo: number, hi: number): this;
  allowedCount(): number;
  isSubsetOf(other: ByteMaskBox): boolean;
  intersect(other: ByteMaskBox, name?: string): ByteMaskBox;
  union(other: ByteMaskBox, name?: string): ByteMaskBox;
  auditBytes(input: string | Uint8Array): { ok: boolean; byteLength: number; violationCount: number; violations: unknown[] };
  toHexMask(): string;
}

export const ASCII_PRINTABLE: ByteMaskBox;
export const HEX_BYTES: ByteMaskBox;

export class UnicodeRangeBox {
  auditString(str: string): { ok: boolean; violationCount: number; violations: Array<{ index: number; hex: string; category: string }> };
}
export const SAFE_TEXT_NO_STEGO: UnicodeRangeBox;

// ---------------------------------------------------------------- opcode-asm-box
export interface OpcodeSpec { byte: number; arity: number; pop: number; push: number; group: string; desc: string }
export const BOX_OPCODES: Readonly<Record<string, OpcodeSpec>>;
export interface AsmInstruction { pc?: number; lineNo?: number; op: string; byte?: number; arg?: number }
export interface AsmProgram { instructions: AsmInstruction[]; labels: Record<string, number> }
export interface AsmPolicy {
  allowedOpcodes?: ByteMaskBox;
  maxStackDepth?: number;
  maxLocals?: number;
  maxSteps?: number;
  allowBackwardJumps?: boolean;
  memoryBytes?: number;
}
export interface AsmViolation { pc: number; code: string; message: string }
export const PURE_MATH_BOX: ByteMaskBox;
export const MEMORY_SANDBOX_BOX: ByteMaskBox;
export const FULL_BOX: ByteMaskBox;
export function assembleBoxed(src: string): AsmProgram;
/** The capability mask is checked against the opcode that executes (`op`); a `byte` that disagrees is a violation. */
export function verifyAsmBox(prog: AsmProgram | AsmInstruction[], policy?: AsmPolicy): {
  ok: boolean;
  policyName: string;
  instructionCount: number;
  stackEnvelope: [number, number];
  maxStackDepth: number;
  maxLocals: number;
  maxSteps: number;
  violations: AsmViolation[];
};
export function runBoxedAsm(prog: AsmProgram | AsmInstruction[], policy?: AsmPolicy): {
  ok: true;
  verification: ReturnType<typeof verifyAsmBox>;
  steps: number;
  stack: number[];
  output: number[];
  top: number | undefined;
};

// ---------------------------------------------------------------- wasm-box
export function parseExprAst(expr: string): Record<string, unknown>;
export function compileExprToWasm(expr: string, opts?: { memoryPages?: number; exportName?: string; includeBoundarySection?: boolean }): Uint8Array;
export interface WasmMemoryLimit { initialPages: number; maxPages: number | null; imported: boolean; flags: number }
export function inspectWasmBinary(bytes: Uint8Array | ArrayBuffer): {
  byteLength: number;
  sections: Array<{ id: number; name: string; offset: number; size: number }>;
  imports: Array<{ module: string; field: string; kind: number }>;
  exports: Array<{ name: string; kind: number; index: number }>;
  memoryLimits: WasmMemoryLimit[];
  hasStartSection: boolean;
  codeBytes: number;
  boundaryManifest: Record<string, unknown> | null;
};
export interface WasmPolicy { maxImports?: number; maxMemoryPages?: number; forbidStartSection?: boolean; maxCodeBytes?: number }
/** Structural policy check plus WebAssembly.validate. It does not bound run time: an infinite loop passes. */
export function verifyWasmBox(bytes: Uint8Array | ArrayBuffer, policy?: WasmPolicy): {
  ok: boolean;
  info: ReturnType<typeof inspectWasmBinary>;
  policy: Required<WasmPolicy>;
  violations: Array<{ code: string; message: string }>;
};
export function injectForbiddenImportWasm(expr?: string): Uint8Array;
export function instantiateBoxedWasm(bytes: Uint8Array | ArrayBuffer, policy?: WasmPolicy, importObject?: WebAssembly.Imports): Promise<{
  verification: ReturnType<typeof verifyWasmBox>;
  instance: WebAssembly.Instance;
  exports: WebAssembly.Exports;
}>;

// ---------------------------------------------------------------- interval-ds-box
/** Next representable double above / below x (used for outward rounding). */
export function nextUp(x: number): number;
export function nextDown(x: number): number;
export class IntervalBox {
  readonly lo: number;
  readonly hi: number;
  constructor(lo: number, hi: number);
  static point(v: number): IntervalBox;
  contains(x: number): boolean;
  add(other: IntervalBox): IntervalBox;
  sub(other: IntervalBox): IntervalBox;
  neg(): IntervalBox;
  mul(other: IntervalBox): IntervalBox;
  div(other: IntervalBox): IntervalBox;
  abs(): IntervalBox;
  sqrt(): IntervalBox;
  min(other: IntervalBox): IntervalBox;
  max(other: IntervalBox): IntervalBox;
  clamp(lo: number, hi: number): IntervalBox;
}
export class IntervalViolationError extends Error {
  readonly code: string;
}
export function evaluateExpressionBox(expr: string, env: Record<string, [number, number] | IntervalBox>): IntervalBox;
export interface FramedBoxOptions { hmacKey?: string | Uint8Array }
export function encodeFramedBox(obj: Record<string, unknown>, options?: FramedBoxOptions): Promise<Uint8Array>;
export function decodeFramedBox(bytes: Uint8Array | ArrayBuffer): {
  version: number;
  fieldCount: number;
  fields: Record<string, unknown>;
  bodyBytes: Uint8Array;
  footerSha256Hex: string;
};
export function verifyFramedBox<T = Record<string, unknown>>(
  packet: Uint8Array,
  predicate?: ((fields: T) => boolean) | null,
  options?: FramedBoxOptions,
): Promise<{ ok: boolean; code: string; authenticated?: boolean; decoded?: ReturnType<typeof decodeFramedBox>; error?: string }>;

// ---------------------------------------------------------------- css-box
export function decodeCssEscapes(text: string): string;
export function auditCssBox(css: string, policy?: {
  maxZIndex?: number;
  requireContain?: boolean;
  allowFixedPosition?: boolean;
  allowExternalUrl?: boolean;
  allowImport?: boolean;
  allowAttributeProbe?: boolean;
}): { ok: boolean; hasContain: boolean; violations: Array<{ code: string; message: string }> };

// ---------------------------------------------------------------- ed25519-trust
/** 64-hex raw key, an SPKI base64 string, or an Ed25519 JWK. */
export type Ed25519PublicKeyInput = string | JsonWebKey;
export function isSmallOrderKey(pubHex: string): boolean;
export function ed25519PublicKeyHex(key: Ed25519PublicKeyInput | null | undefined): string | null;
export function trustedEd25519Keys(keys: Ed25519PublicKeyInput | Ed25519PublicKeyInput[] | null | undefined): Set<string> | null;

// ---------------------------------------------------------------- media-box
export function generateProceduralPatternRgba(width?: number, height?: number, seed?: number): Uint8Array;
export function encodePngRgba(width: number, height: number, rgba: Uint8Array, extraChunks?: Array<{ type: string; data: Uint8Array }>): Uint8Array;
export function parsePngChunks(pngBytes: Uint8Array | ArrayBuffer): {
  chunks: Array<{ type: string; offset: number; length: number; data: Uint8Array; storedCrc: number; computedCrc: number; crcOk: boolean }>;
  allCrcValid: boolean;
  trailingBytes: number;
};
export function generateEd25519KeyPair(): Promise<CryptoKeyPair>;
export interface MediaBoxEnvelope {
  schema: string;
  boxDigest: string;
  payload: Record<string, unknown> & { metadata?: Record<string, unknown> };
  publicKeyJwk: JsonWebKey;
  signatureB64u: string;
}
export function createMediaBoundaryBox(opts: {
  width?: number;
  height?: number;
  rgba?: Uint8Array | null;
  policyBox?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
  parentBoxDigest?: string | null;
  keyPair?: CryptoKeyPair | null;
}): Promise<{ pngBytes: Uint8Array; rgba: Uint8Array; manifest: MediaBoxEnvelope; boxDigest: string; publicKeyJwk: JsonWebKey; keyPair: CryptoKeyPair }>;
/**
 * `ok` requires a caller-trusted key. Pass the key(s) directly or `{ expectedPublicKeys, maxPixels }`.
 * With no key: `ok: false`, `trusted: false`, `integrityOk` still reports the file's own consistency.
 */
export function verifyMediaBoundaryBox(
  pngBytes: Uint8Array | ArrayBuffer,
  expectedKeysOrOptions?: Ed25519PublicKeyInput | Ed25519PublicKeyInput[] | { expectedPublicKeys?: Ed25519PublicKeyInput | Ed25519PublicKeyInput[]; maxPixels?: number } | null,
): Promise<{
  ok: boolean;
  integrityOk: boolean;
  trusted: boolean;
  crcValid: boolean;
  payloadHashMatch: boolean;
  signatureValid: boolean;
  boxDigest: string | null;
  publicKeyHex: string | null;
  manifest: MediaBoxEnvelope | null;
  chunks?: Array<{ type: string; length: number; crcOk: boolean }>;
  violations: string[];
}>;
export function deriveChildMediaBox(parentPngBytes: Uint8Array, opts?: {
  width?: number;
  height?: number;
  rgba?: Uint8Array;
  policyBox?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
  keyPair?: CryptoKeyPair | null;
  expectedParentPublicKeys?: Ed25519PublicKeyInput | Ed25519PublicKeyInput[];
}): Promise<{ pngBytes: Uint8Array; rgba: Uint8Array; manifest: MediaBoxEnvelope; boxDigest: string; publicKeyJwk: JsonWebKey; keyPair: CryptoKeyPair }>;

// ---------------------------------------------------------------- ecs-merkle-box
export const ECS_MERKLE_LEAF_KEYS: readonly string[];
export function createMulberry32(seed?: number): () => number;
export function packCharsAndDwords(input: string | Uint8Array): { byteLength: number; chars: unknown[]; dwords: unknown[] };
export class EcsRigidbodyArena {
  constructor(opts?: { width?: number; height?: number; mode?: "chars" | "dwords"; text?: string; maxEntities?: number });
  step(dt?: number): { mode: string; entityCount: number; ticks: number; wallBounces: number; pairCollisions: number; outOfBoundsCount: number };
  stats(): { mode: string; entityCount: number; ticks: number; wallBounces: number; pairCollisions: number; outOfBoundsCount: number };
}
export function encodeBytesToDna2Bit(input: string | Uint8Array): string;
export function decodeDna2BitToBytes(seq: string): Uint8Array;
export function analyzeDna(seq: string): { length: number; counts: Record<"A" | "C" | "G" | "T", number>; gcPercent: number; shannonEntropyBits: number; tmWallaceC: number; molecularWeightDa: number };
export function normalizeEcsMerkleLeaves(leavesInput?: Record<string, unknown>): Record<string, string>;
export function buildEcsMerkleTree(leavesInput: Record<string, unknown>): Promise<{ leafKeys: string[]; normalizedLeaves: Record<string, string>; layer1: string[]; layer2: string[]; layer2Upper: string[]; layer3Root: string }>;
export function sealEcsMerkleBundle(leavesInput: Record<string, unknown>, opts?: { sealedAt?: string; keyPair?: CryptoKeyPair }): Promise<Record<string, unknown>>;
export function verifyEcsMerkleBundle(
  bundle: Record<string, unknown>,
  candidateLeavesInputOrOptions?: Record<string, unknown> | { expectedPublicKeys?: Ed25519PublicKeyInput | Ed25519PublicKeyInput[] },
  options?: { expectedPublicKeys?: Ed25519PublicKeyInput | Ed25519PublicKeyInput[] },
): Promise<{
  ok: boolean;
  integrityOk: boolean;
  trusted: boolean;
  publicKeyHex?: string | null;
  error?: string;
  signatureValid: boolean;
  rootMatch: boolean;
  brokenLayer1: number[];
  brokenLayer2: number[];
  brokenLayer2Upper: number[];
  rootBroken: boolean;
  tamperedKeys: string[];
}>;

// ---------------------------------------------------------------- encrypted-box
export const CAPSULE_MAGIC: string;
export const CAPSULE_VERSION: number;
export const MIN_PBKDF2_ITERATIONS: number;
export const MAX_PBKDF2_ITERATIONS: number;
export const TRUTH_STATES: readonly string[];
export function encryptBoxSnapshot(payloadObj: unknown, passphrase: string, opts?: { iterations?: number; maxIterations?: number }): Promise<{ bytes: Uint8Array; base64: string; sha256Hex: string; iterations: number; gzipped: boolean; plaintextBytes: number; compressedBytes: number; totalBytes: number }>;
export function decryptBoxSnapshot(bytesOrBase64: Uint8Array | string, passphrase: string, opts?: { maxIterations?: number }): Promise<{ ok: boolean; payload?: unknown; metadata?: Record<string, unknown>; code?: string; error?: string }>;
/** VERIFIED_* and CONTRADICTED states require non-empty evidence. */
export class TruthLedger {
  constructor(initialEntries?: Array<{ id: string; claim: string; state: string; evidence?: string; updatedAt?: string }>);
  static assertValidState(state: string): void;
  record(id: string, claim: string, state: string, evidence?: string, timestamp?: string): Record<string, unknown>;
  transition(id: string, nextState: string, evidence?: string, timestamp?: string): Record<string, unknown>;
  get(id: string): Record<string, unknown> | null;
  list(): Array<Record<string, unknown>>;
  summary(): { total: number; counts: Record<string, number>; allEntries: Array<Record<string, unknown>> };
  toJSON(): Record<string, unknown>;
  static fromJSON(obj: Record<string, unknown>): TruthLedger;
}
