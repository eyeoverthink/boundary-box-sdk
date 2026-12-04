/**
 * Real WebAssembly LEB128 Compiler & Pre-Instantiation Binary Capability Verifier (H3)
 * Compiles (x: f64, y: f64) -> f64 expressions to real .wasm binaries with an embedded
 * custom "boundary.box" section, parses raw LEB128 sections BEFORE WebAssembly.instantiate(),
 * and fails closed on forbidden imports, memory overflows, or implicit start sections.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

const SECTION_NAMES = {
  0: "Custom",
  1: "Type",
  2: "Import",
  3: "Function",
  4: "Table",
  5: "Memory",
  6: "Global",
  7: "Export",
  8: "Start",
  9: "Element",
  10: "Code",
  11: "Data",
};

function encodeUleb(value) {
  let v = value >>> 0;
  const out = [];
  do {
    let byte = v & 0x7f;
    v >>>= 7;
    if (v !== 0) byte |= 0x80;
    out.push(byte);
  } while (v !== 0);
  return out;
}

function readUleb(bytes, offset) {
  let result = 0;
  let shift = 0;
  let pos = offset;
  while (pos < bytes.length) {
    const byte = bytes[pos++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return { value: result >>> 0, next: pos };
    shift += 7;
    if (shift > 35) throw new Error("LEB128 integer overflow");
  }
  throw new Error("Truncated LEB128 integer");
}

// Reads WebAssembly `limits` (memory or table): flags byte, min, optional max. Bit 0 = has max,
// bit 1 = shared, bit 2 = 64-bit index (memory64).
function readLimits(bytes, p) {
  const flags = bytes[p++];
  const minRead = readUleb(bytes, p);
  p = minRead.next;
  let max = null;
  if ((flags & 1) !== 0) {
    const maxRead = readUleb(bytes, p);
    max = maxRead.value;
    p = maxRead.next;
  }
  return { flags, min: minRead.value, max, next: p };
}

function encodeVec(items) {
  return [...encodeUleb(items.length), ...items.flat()];
}

function encodeStr(str) {
  const bytes = Array.from(new TextEncoder().encode(str));
  return [...encodeUleb(bytes.length), ...bytes];
}

function makeSection(id, payload) {
  return [id, ...encodeUleb(payload.length), ...payload];
}

function encodeF64(num) {
  const buf = new ArrayBuffer(8);
  new DataView(buf).setFloat64(0, num, true);
  return Array.from(new Uint8Array(buf));
}

function tokenizeExpr(expr) {
  const tokens = [];
  const src = String(expr);
  let i = 0;
  while (i < src.length) {
    const ch = src[i];
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if ("+-*/(),".includes(ch)) {
      tokens.push({ type: ch, value: ch });
      i += 1;
      continue;
    }
    if (/[0-9.]/.test(ch)) {
      let j = i;
      while (j < src.length && /[0-9.]/.test(src[j])) j += 1;
      const val = Number(src.slice(i, j));
      if (!Number.isFinite(val)) throw new Error(`Invalid number near '${src.slice(i, j)}'`);
      tokens.push({ type: "NUM", value: val });
      i = j;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let j = i;
      while (j < src.length && /[A-Za-z0-9_]/.test(src[j])) j += 1;
      tokens.push({ type: "ID", value: src.slice(i, j) });
      i = j;
      continue;
    }
    throw new Error(`Unexpected character '${ch}' in expression`);
  }
  return tokens;
}

export function parseExprAst(expr) {
  const tokens = tokenizeExpr(expr);
  let pos = 0;
  const peek = () => tokens[pos] || null;
  const consume = (type) => {
    const t = peek();
    if (!t || (type && t.type !== type)) {
      throw new Error(`Expected '${type || "token"}' in expression`);
    }
    pos += 1;
    return t;
  };

  function parseAddSub() {
    let node = parseMulDiv();
    while (peek() && (peek().type === "+" || peek().type === "-")) {
      const op = consume().type;
      const right = parseMulDiv();
      node = { kind: "bin", op, left: node, right };
    }
    return node;
  }

  function parseMulDiv() {
    let node = parseUnary();
    while (peek() && (peek().type === "*" || peek().type === "/")) {
      const op = consume().type;
      const right = parseUnary();
      node = { kind: "bin", op, left: node, right };
    }
    return node;
  }

  function parseUnary() {
    if (peek() && peek().type === "-") {
      consume("-");
      return { kind: "unary", op: "neg", arg: parseUnary() };
    }
    return parsePrimary();
  }

  function parsePrimary() {
    const t = peek();
    if (!t) throw new Error("Unexpected end of expression");
    if (t.type === "NUM") {
      consume("NUM");
      return { kind: "num", value: t.value };
    }
    if (t.type === "(") {
      consume("(");
      const inner = parseAddSub();
      consume(")");
      return inner;
    }
    if (t.type === "ID") {
      consume("ID");
      if (peek() && peek().type === "(") {
        consume("(");
        const args = [parseAddSub()];
        while (peek() && peek().type === ",") {
          consume(",");
          args.push(parseAddSub());
        }
        consume(")");
        return { kind: "call", name: t.value, args };
      }
      if (t.value !== "x" && t.value !== "y") {
        throw new Error(`Unknown variable '${t.value}' (allowed variables: x, y)`);
      }
      return { kind: "var", name: t.value };
    }
    throw new Error(`Unexpected token '${t.type}'`);
  }

  const ast = parseAddSub();
  if (pos !== tokens.length) throw new Error(`Trailing token '${tokens[pos].value}'`);
  return ast;
}

function emitWasmAst(node, out) {
  switch (node.kind) {
    case "num":
      out.push(0x44, ...encodeF64(node.value));
      return;
    case "var":
      out.push(0x20, node.name === "x" ? 0x00 : 0x01);
      return;
    case "unary":
      emitWasmAst(node.arg, out);
      out.push(0x9a); // f64.neg
      return;
    case "bin": {
      emitWasmAst(node.left, out);
      emitWasmAst(node.right, out);
      const map = { "+": 0xa0, "-": 0xa1, "*": 0xa2, "/": 0xa3 };
      out.push(map[node.op]);
      return;
    }
    case "call": {
      if (node.name === "abs" || node.name === "sqrt") {
        if (node.args.length !== 1) throw new Error(`${node.name}() takes 1 argument`);
        emitWasmAst(node.args[0], out);
        out.push(node.name === "abs" ? 0x99 : 0x9f);
        return;
      }
      if (node.name === "min" || node.name === "max") {
        if (node.args.length !== 2) throw new Error(`${node.name}() takes 2 arguments`);
        emitWasmAst(node.args[0], out);
        emitWasmAst(node.args[1], out);
        out.push(node.name === "min" ? 0xa4 : 0xa5);
        return;
      }
      throw new Error(`Unsupported WASM function '${node.name}' (allowed: abs, sqrt, min, max)`);
    }
  }
}

/**
 * Compile (x: f64, y: f64) -> f64 expression to a real standalone WebAssembly 1.0 module.
 */
export function compileExprToWasm(expr, options = {}) {
  const ast = parseExprAst(expr);
  const codeOps = [];
  emitWasmAst(ast, codeOps);
  codeOps.push(0x0b); // end

  const exportName = options.exportName || "eval";
  const memoryPages = options.memoryPages ?? 1;
  const includeBoundarySection = options.includeBoundarySection ?? true;

  // Section 1: Type ( (f64, f64) -> f64 )
  const typeSec = makeSection(1, encodeVec([[0x60, 0x02, 0x7c, 0x7c, 0x01, 0x7c]]));
  // Section 3: Function [0]
  const funcSec = makeSection(3, encodeVec([[0x00]]));
  // Section 5: Memory (optional)
  const memSec =
    memoryPages > 0 ? makeSection(5, encodeVec([[0x01, ...encodeUleb(memoryPages), ...encodeUleb(memoryPages)]])) : [];
  // Section 7: Export
  const exports = [[...encodeStr(exportName), 0x00, 0x00]];
  if (memoryPages > 0) {
    exports.push([...encodeStr("memory"), 0x02, 0x00]);
  }
  const exportSec = makeSection(7, encodeVec(exports));

  // Section 10: Code
  const body = [0x00, ...codeOps]; // 0 local vectors
  const codeEntry = [...encodeUleb(body.length), ...body];
  const codeSec = makeSection(10, encodeVec([codeEntry]));

  // Custom "boundary.box" section
  let customSec = [];
  if (includeBoundarySection) {
    const manifestJson = JSON.stringify({
      schema: "boundary-box/wasm/1",
      expr,
      exportName,
      capabilities: {
        maxImports: 0,
        memoryPages,
        forbidStartSection: true,
      },
    });
    const payload = [...encodeStr("boundary.box"), ...Array.from(new TextEncoder().encode(manifestJson))];
    customSec = makeSection(0, payload);
  }

  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d,
    0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...exportSec,
    ...codeSec,
    ...customSec,
  ]);
}

export function inspectWasmBinary(rawBytes) {
  const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  if (
    bytes.length < 8 ||
    bytes[0] !== 0x00 ||
    bytes[1] !== 0x61 ||
    bytes[2] !== 0x73 ||
    bytes[3] !== 0x6d ||
    bytes[4] !== 0x01 ||
    bytes[5] !== 0x00 ||
    bytes[6] !== 0x00 ||
    bytes[7] !== 0x00
  ) {
    throw new Error("Invalid WebAssembly magic header or version");
  }

  const sections = [];
  const imports = [];
  const exports = [];
  const memoryLimits = [];
  let hasStartSection = false;
  let codeBytes = 0;
  let boundaryManifest = null;
  const decoder = new TextDecoder();

  let offset = 8;
  while (offset < bytes.length) {
    const id = bytes[offset++];
    const lenRead = readUleb(bytes, offset);
    const size = lenRead.value;
    offset = lenRead.next;
    const end = offset + size;
    if (end > bytes.length) throw new Error(`Truncated WASM section id=${id}`);

    sections.push({ id, name: SECTION_NAMES[id] || `Unknown(${id})`, offset, size });

    if (id === 0) {
      const nameLen = readUleb(bytes, offset);
      const secName = decoder.decode(bytes.slice(nameLen.next, nameLen.next + nameLen.value));
      const restStart = nameLen.next + nameLen.value;
      if (secName === "boundary.box") {
        try {
          boundaryManifest = JSON.parse(decoder.decode(bytes.slice(restStart, end)));
        } catch {
          boundaryManifest = { raw: true };
        }
      }
    } else if (id === 2) {
      const cnt = readUleb(bytes, offset);
      let p = cnt.next;
      for (let i = 0; i < cnt.value && p < end; i++) {
        const modLen = readUleb(bytes, p);
        const mod = decoder.decode(bytes.slice(modLen.next, modLen.next + modLen.value));
        const fldLen = readUleb(bytes, modLen.next + modLen.value);
        const field = decoder.decode(bytes.slice(fldLen.next, fldLen.next + fldLen.value));
        p = fldLen.next + fldLen.value;
        const kind = bytes[p++];
        // Each import kind has its own descriptor shape; reading one LEB for all of them mis-parsed every
        // import after a table, memory or global import, and never saw an imported memory's limits.
        if (kind === 0x00) {
          p = readUleb(bytes, p).next; // function: type index
        } else if (kind === 0x01) {
          p += 1; // table: reftype
          p = readLimits(bytes, p).next;
        } else if (kind === 0x02) {
          const lim = readLimits(bytes, p);
          p = lim.next;
          memoryLimits.push({ initialPages: lim.min, maxPages: lim.max, imported: true, flags: lim.flags });
        } else if (kind === 0x03) {
          p += 2; // global: valtype + mutability
        } else if (kind === 0x04) {
          p += 1; // tag: attribute
          p = readUleb(bytes, p).next;
        } else {
          throw new Error(`Unknown WASM import kind 0x${kind.toString(16)}`);
        }
        imports.push({ module: mod, field, kind });
      }
    } else if (id === 5) {
      const cnt = readUleb(bytes, offset);
      let p = cnt.next;
      for (let i = 0; i < cnt.value && p < end; i++) {
        const lim = readLimits(bytes, p);
        p = lim.next;
        memoryLimits.push({ initialPages: lim.min, maxPages: lim.max, imported: false, flags: lim.flags });
      }
    } else if (id === 7) {
      const cnt = readUleb(bytes, offset);
      let p = cnt.next;
      for (let i = 0; i < cnt.value && p < end; i++) {
        const nameLen = readUleb(bytes, p);
        const name = decoder.decode(bytes.slice(nameLen.next, nameLen.next + nameLen.value));
        p = nameLen.next + nameLen.value;
        const kind = bytes[p++];
        const idx = readUleb(bytes, p);
        p = idx.next;
        exports.push({ name, kind, index: idx.value });
      }
    } else if (id === 8) {
      hasStartSection = true;
    } else if (id === 10) {
      codeBytes = size;
    }

    offset = end;
  }

  return {
    byteLength: bytes.length,
    sections,
    imports,
    exports,
    memoryLimits,
    hasStartSection,
    codeBytes,
    boundaryManifest,
  };
}

export function verifyWasmBox(rawBytes, policy = {}) {
  const maxImports = policy.maxImports ?? 0;
  const maxMemoryPages = policy.maxMemoryPages ?? 1;
  const forbidStartSection = policy.forbidStartSection ?? true;
  const maxCodeBytes = policy.maxCodeBytes ?? 16384;

  const info = inspectWasmBinary(rawBytes);
  const violations = [];

  // The section walk does not decode function bodies; let the engine's own validator do that, so a module
  // that would not compile is never reported as ok.
  const bytesForValidate = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  if (typeof WebAssembly !== "undefined" && !WebAssembly.validate(bytesForValidate)) {
    violations.push({
      code: "INVALID_WASM_MODULE",
      message: "WebAssembly.validate rejected the module (malformed code or types)",
    });
  }

  if (info.imports.length > maxImports) {
    violations.push({
      code: "FORBIDDEN_WASM_IMPORT",
      message: `Found ${info.imports.length} host import(s) (${info.imports.map((x) => `${x.module}.${x.field}`).join(", ")}); maxImports=${maxImports}`,
    });
  }
  for (const mem of info.memoryLimits) {
    // A memory without a declared maximum can grow without limit at run time (memory.grow), so it cannot be
    // inside a page ceiling.
    if (mem.maxPages === null) {
      violations.push({
        code: "MEMORY_MAX_REQUIRED",
        message: `${mem.imported ? "Imported memory" : "Memory"} declares no maximum; it can grow past maxMemoryPages=${maxMemoryPages}`,
      });
    }
    const bound = mem.maxPages ?? Infinity;
    if (mem.initialPages > maxMemoryPages || bound > maxMemoryPages) {
      violations.push({
        code: "MEMORY_PAGE_OVERFLOW",
        message: `Memory pages (${mem.initialPages}/${bound}) exceed maxMemoryPages=${maxMemoryPages}`,
      });
    }
  }
  if (forbidStartSection && info.hasStartSection) {
    violations.push({
      code: "FORBIDDEN_START_SECTION",
      message: "Implicit WASM Start section (id=8) denied by policy",
    });
  }
  if (info.codeBytes > maxCodeBytes) {
    violations.push({
      code: "CODE_SIZE_OVERFLOW",
      message: `Code section (${info.codeBytes} B) exceeds maxCodeBytes=${maxCodeBytes}`,
    });
  }

  return {
    ok: violations.length === 0,
    info,
    policy: { maxImports, maxMemoryPages, forbidStartSection, maxCodeBytes },
    violations,
  };
}

/**
 * Construct a structurally valid WASM module containing an external Import section
 * `env.exfiltrate () -> void` to demonstrate pre-instantiation fail-closed rejection.
 */
export function injectForbiddenImportWasm(expr = "x * 2") {
  const ast = parseExprAst(expr);
  const codeOps = [];
  emitWasmAst(ast, codeOps);
  codeOps.push(0x0b);

  // Type 0: (f64, f64) -> f64; Type 1: () -> ()
  const typeSec = makeSection(
    1,
    encodeVec([
      [0x60, 0x02, 0x7c, 0x7c, 0x01, 0x7c],
      [0x60, 0x00, 0x00],
    ]),
  );
  // Import func 0: env.exfiltrate : type 1
  const importSec = makeSection(2, encodeVec([[...encodeStr("env"), ...encodeStr("exfiltrate"), 0x00, 0x01]]));
  // Defined func index is now 1
  const funcSec = makeSection(3, encodeVec([[0x00]]));
  const exportSec = makeSection(7, encodeVec([[...encodeStr("eval"), 0x00, 0x01]]));
  const body = [0x00, ...codeOps];
  const codeSec = makeSection(10, encodeVec([[...encodeUleb(body.length), ...body]]));

  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d,
    0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...importSec,
    ...funcSec,
    ...exportSec,
    ...codeSec,
  ]);
}

export async function instantiateBoxedWasm(rawBytes, policy = {}, importObject = {}) {
  // Verify and instantiate the same private copy of the bytes.
  const bytes = rawBytes instanceof Uint8Array ? rawBytes.slice() : new Uint8Array(rawBytes).slice();
  const verification = verifyWasmBox(bytes, policy);
  if (!verification.ok) {
    const first = verification.violations[0];
    throw new Error(`WASM_BOX_REJECTED (${first.code}): ${first.message}`);
  }
  const instantiated = await WebAssembly.instantiate(bytes, importObject);
  return {
    verification,
    instance: instantiated.instance,
    exports: instantiated.instance.exports,
  };
}
