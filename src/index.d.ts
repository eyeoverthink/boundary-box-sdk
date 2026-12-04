export const VERSION: string;

export class ByteMaskBox {
  readonly name: string;
  readonly words: Uint32Array;
  constructor(name?: string, words?: Uint32Array);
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

export const PURE_MATH_BOX: ByteMaskBox;
export const MEMORY_SANDBOX_BOX: ByteMaskBox;
export const FULL_BOX: ByteMaskBox;
export function assembleBoxed(src: string): unknown[];
export function verifyAsmBox(prog: unknown[], opts?: { allowedOpcodes?: ByteMaskBox }): { ok: boolean; stackEnvelope: [number, number]; violations: unknown[] };
export function runBoxedAsm(prog: unknown[], opts?: { allowedOpcodes?: ByteMaskBox }): { top: number; steps: number; memory?: unknown };

export function compileExprToWasm(expr: string, opts?: { memoryPages?: number }): Uint8Array;
export function inspectWasmBinary(bytes: Uint8Array): { imports: unknown[]; memoryLimits: Array<{ maxPages: number }>; boundaryManifest: Record<string, unknown>; sections: unknown[] };
export function verifyWasmBox(bytes: Uint8Array, opts?: { maxImports?: number; maxMemoryPages?: number }): { ok: boolean; info: ReturnType<typeof inspectWasmBinary>; violations: unknown[] };
export function injectForbiddenImportWasm(expr: string): Uint8Array;
export function instantiateBoxedWasm(bytes: Uint8Array, opts?: { maxImports?: number; maxMemoryPages?: number }): Promise<{ verification: ReturnType<typeof verifyWasmBox>; exports: { eval: (x: number, y: number) => number } }>;

export class IntervalBox {
  readonly lo: number;
  readonly hi: number;
  constructor(lo: number, hi: number);
  static point(v: number): IntervalBox;
  contains(x: number): boolean;
  clamp(lo: number, hi: number): IntervalBox;
}
export class IntervalViolationError extends Error {
  readonly code: string;
}
export function evaluateExpressionBox(expr: string, env: Record<string, [number, number] | IntervalBox>): IntervalBox;
export function encodeFramedBox(obj: unknown): Promise<Uint8Array>;
export function verifyFramedBox<T = Record<string, unknown>>(packet: Uint8Array, predicate?: (obj: T) => boolean): Promise<{ ok: boolean; payload?: T; error?: string }>;

export function auditCssBox(css: string): { ok: boolean; violations: Array<{ code: string; message: string }> };

export function generateProceduralPatternRgba(width: number, height: number, seed?: number): Uint8Array;
export function parsePngChunks(pngBytes: Uint8Array): { chunks: Array<{ type: string; offset: number; length: number }> };
export function createMediaBoundaryBox(opts: { width: number; height: number; rgba: Uint8Array; metadata?: Record<string, unknown> }): Promise<{ pngBytes: Uint8Array; boxDigest: string }>;
export function verifyMediaBoundaryBox(pngBytes: Uint8Array): Promise<{ ok: boolean; crcValid: boolean; payloadHashMatch: boolean; signatureValid: boolean; boxDigest: string | null; manifest?: { payload: Record<string, unknown> }; chunks: unknown[]; violations: string[] }>;
export function deriveChildMediaBox(parentPngBytes: Uint8Array, opts: { width: number; height: number; rgba: Uint8Array; metadata?: Record<string, unknown> }): Promise<{ pngBytes: Uint8Array; boxDigest: string }>;

export const ECS_MERKLE_LEAF_KEYS: readonly string[];
export function packCharsAndDwords(input: string | Uint8Array): { byteLength: number; chars: unknown[]; dwords: unknown[] };
export class EcsRigidbodyArena {
  constructor(opts?: { width?: number; height?: number; mode?: "chars" | "dwords"; text?: string; maxEntities?: number });
  step(dt?: number): { mode: string; entityCount: number; ticks: number; wallBounces: number; pairCollisions: number; outOfBoundsCount: number };
  stats(): { mode: string; entityCount: number; ticks: number; wallBounces: number; pairCollisions: number; outOfBoundsCount: number };
}
export function encodeBytesToDna2Bit(input: string | Uint8Array): string;
export function decodeDna2BitToBytes(seq: string): Uint8Array;
export function analyzeDna(seq: string): { length: number; counts: Record<"A" | "C" | "G" | "T", number>; gcPercent: number; shannonEntropyBits: number; tmWallaceC: number; molecularWeightDa: number };
export function buildEcsMerkleTree(leavesInput: Record<string, string>): Promise<{ leafKeys: string[]; normalizedLeaves: Record<string, string>; layer1: string[]; layer2: string[]; layer2Upper: string[]; layer3Root: string }>;
export function sealEcsMerkleBundle(leavesInput: Record<string, string>, opts?: { sealedAt?: string; keyPair?: CryptoKeyPair }): Promise<Record<string, unknown>>;
export function verifyEcsMerkleBundle(bundle: Record<string, unknown>, candidateLeavesInput?: Record<string, string>): Promise<{ ok: boolean; signatureValid: boolean; rootMatch: boolean; brokenLayer1: number[]; brokenLayer2: number[]; brokenLayer2Upper: number[]; rootBroken: boolean; tamperedKeys: string[] }>;

export const MIN_PBKDF2_ITERATIONS: number;
export const TRUTH_STATES: readonly string[];
export function encryptBoxSnapshot(payloadObj: unknown, passphrase: string, opts?: { iterations?: number }): Promise<{ bytes: Uint8Array; base64: string; sha256Hex: string; iterations: number; gzipped: boolean; plaintextBytes: number; compressedBytes: number; totalBytes: number }>;
export function decryptBoxSnapshot(bytesOrBase64: Uint8Array | string, passphrase: string): Promise<{ ok: boolean; payload?: unknown; metadata?: Record<string, unknown>; code?: string; error?: string }>;
export class TruthLedger {
  record(id: string, claim: string, state: string, evidence?: string, timestamp?: string): Record<string, unknown>;
  transition(id: string, nextState: string, evidence?: string, timestamp?: string): Record<string, unknown>;
  get(id: string): Record<string, unknown> | null;
  list(): Array<Record<string, unknown>>;
  summary(): { total: number; counts: Record<string, number>; allEntries: Array<Record<string, unknown>> };
  toJSON(): Record<string, unknown>;
  static fromJSON(obj: Record<string, unknown>): TruthLedger;
}
