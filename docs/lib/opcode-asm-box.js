/**
 * Opcode & Assembly Static Boundary Box Verifier (H2)
 * eBPF-style pre-execution verification over 256-bit opcode masks, stack depth
 * envelopes, local-slot bounds, jump ranges, and deterministic step limits.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

import { ByteMaskBox } from "./byte-char-box.js";

export const BOX_OPCODES = Object.freeze({
  NOP:     { byte: 0x00, arity: 0, pop: 0, push: 0, group: "core", desc: "No operation" },
  HALT:    { byte: 0x01, arity: 0, pop: 0, push: 0, group: "core", desc: "Terminate execution cleanly" },
  PUSH:    { byte: 0x02, arity: 1, pop: 0, push: 1, group: "core", desc: "Push immediate float64" },
  POP:     { byte: 0x03, arity: 0, pop: 1, push: 0, group: "core", desc: "Discard top value" },
  DUP:     { byte: 0x04, arity: 0, pop: 1, push: 2, group: "core", desc: "Duplicate top value" },
  SWAP:    { byte: 0x05, arity: 0, pop: 2, push: 2, group: "core", desc: "Swap top two values" },
  ADD:     { byte: 0x10, arity: 0, pop: 2, push: 1, group: "math", desc: "a + b" },
  SUB:     { byte: 0x11, arity: 0, pop: 2, push: 1, group: "math", desc: "a - b" },
  MUL:     { byte: 0x12, arity: 0, pop: 2, push: 1, group: "math", desc: "a * b" },
  DIV:     { byte: 0x13, arity: 0, pop: 2, push: 1, group: "math", desc: "a / b (traps div0)" },
  EQ:      { byte: 0x20, arity: 0, pop: 2, push: 1, group: "cmp",  desc: "a === b ? 1 : 0" },
  LT:      { byte: 0x21, arity: 0, pop: 2, push: 1, group: "cmp",  desc: "a < b ? 1 : 0" },
  JMP:     { byte: 0x30, arity: 1, pop: 0, push: 0, group: "ctrl", desc: "Jump to label/pc" },
  JZ:      { byte: 0x31, arity: 1, pop: 1, push: 0, group: "ctrl", desc: "Pop; jump if === 0" },
  LOAD:    { byte: 0x40, arity: 1, pop: 0, push: 1, group: "local", desc: "Push local[idx]" },
  STORE:   { byte: 0x41, arity: 1, pop: 1, push: 0, group: "local", desc: "Pop into local[idx]" },
  M_LOAD:  { byte: 0x50, arity: 0, pop: 1, push: 1, group: "mem",  desc: "Load int32 from memory[addr]" },
  M_STORE: { byte: 0x51, arity: 0, pop: 2, push: 0, group: "mem",  desc: "Store val at memory[addr]" },
  EMIT:    { byte: 0x60, arity: 0, pop: 1, push: 0, group: "io",   desc: "Append value to output trace" },
});

const BY_NAME = new Map(Object.entries(BOX_OPCODES));

export const PURE_MATH_BOX = ByteMaskBox.fromBytes(
  [
    BOX_OPCODES.NOP.byte,
    BOX_OPCODES.HALT.byte,
    BOX_OPCODES.PUSH.byte,
    BOX_OPCODES.POP.byte,
    BOX_OPCODES.DUP.byte,
    BOX_OPCODES.SWAP.byte,
    BOX_OPCODES.ADD.byte,
    BOX_OPCODES.SUB.byte,
    BOX_OPCODES.MUL.byte,
    BOX_OPCODES.DIV.byte,
    BOX_OPCODES.EQ.byte,
    BOX_OPCODES.LT.byte,
    BOX_OPCODES.JMP.byte,
    BOX_OPCODES.JZ.byte,
    BOX_OPCODES.LOAD.byte,
    BOX_OPCODES.STORE.byte,
  ],
  "PURE_MATH_BOX",
);

export const MEMORY_SANDBOX_BOX = PURE_MATH_BOX.clone("MEMORY_SANDBOX_BOX")
  .allowByte(BOX_OPCODES.M_LOAD.byte)
  .allowByte(BOX_OPCODES.M_STORE.byte);

export const FULL_BOX = MEMORY_SANDBOX_BOX.clone("FULL_BOX").allowByte(BOX_OPCODES.EMIT.byte);

export function assembleBoxed(source) {
  const lines = String(source).split(/\r?\n/);
  const labels = new Map();
  const staged = [];
  let pc = 0;

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    let line = lines[i].replace(/;.*$/, "").trim();
    if (!line) continue;

    while (true) {
      const m = line.match(/^([A-Za-z_][A-Za-z0-9_]*):(?:\s+(.*))?$/);
      if (!m) break;
      if (labels.has(m[1])) throw new Error(`Line ${lineNo}: duplicate label '${m[1]}'`);
      labels.set(m[1], pc);
      line = (m[2] || "").trim();
      if (!line) break;
    }
    if (!line) continue;

    const parts = line.split(/\s+/);
    const op = parts[0].toUpperCase();
    const spec = BY_NAME.get(op);
    if (!spec) throw new Error(`Line ${lineNo}: unknown opcode '${op}'`);
    if (parts.length - 1 !== spec.arity) {
      throw new Error(`Line ${lineNo}: '${op}' expects ${spec.arity} operand(s), got ${parts.length - 1}`);
    }
    staged.push({ pc, lineNo, op, spec, rawArg: parts[1] });
    pc += 1;
  }

  const instructions = staged.map((item) => {
    let arg;
    if (item.spec.arity === 1) {
      if (labels.has(item.rawArg)) arg = labels.get(item.rawArg);
      else if (/^-?0x[0-9a-fA-F]+$/.test(item.rawArg)) arg = Number.parseInt(item.rawArg, 16);
      else if (/^-?\d+(\.\d+)?$/.test(item.rawArg)) arg = Number(item.rawArg);
      else throw new Error(`Line ${item.lineNo}: invalid operand '${item.rawArg}'`);
    }
    return {
      pc: item.pc,
      lineNo: item.lineNo,
      op: item.op,
      byte: item.spec.byte,
      arg,
    };
  });

  return { instructions, labels: Object.fromEntries(labels.entries()) };
}

/**
 * Abstract-interpretation static verifier:
 * Verifies opcode capability mask, stack-depth envelope [minDepth, maxDepth],
 * jump target bounds [0, len], local slot bounds [0, maxLocals), before execution.
 */
export function verifyAsmBox(program, policy = {}) {
  const instructions = Array.isArray(program) ? program : program.instructions || [];
  const allowedOpcodes = policy.allowedOpcodes ?? PURE_MATH_BOX;
  const maxStackDepth = policy.maxStackDepth ?? 64;
  const maxLocals = policy.maxLocals ?? 16;
  const maxSteps = policy.maxSteps ?? 2000;
  const allowBackwardJumps = policy.allowBackwardJumps ?? true;

  const violations = [];
  const len = instructions.length;

  for (let i = 0; i < instructions.length; i++) {
    const ins = instructions[i];
    // The capability check must look at what the VM will execute: `ins.op`. `ins.byte` is only a label; a
    // program written by hand could say {op:"M_STORE", byte:0x00} and the old check read the byte (NOP).
    const spec = ins && typeof ins.op === "string" && Object.prototype.hasOwnProperty.call(BOX_OPCODES, ins.op)
      ? BOX_OPCODES[ins.op]
      : null;
    if (!spec) {
      violations.push({
        pc: i,
        code: "UNKNOWN_OPCODE",
        message: `Unknown opcode ${JSON.stringify(ins && ins.op)} at index ${i}`,
      });
      continue;
    }
    if (ins.pc !== undefined && ins.pc !== i) {
      violations.push({
        pc: i,
        code: "PC_MISMATCH",
        message: `Instruction at index ${i} claims pc=${ins.pc}`,
      });
    }
    if (ins.byte !== undefined && ins.byte !== spec.byte) {
      violations.push({
        pc: i,
        code: "OPCODE_BYTE_MISMATCH",
        message: `${ins.op} carries byte 0x${Number(ins.byte).toString(16)} but executes as 0x${spec.byte.toString(16)}`,
      });
    }
    if (!allowedOpcodes.contains(spec.byte)) {
      violations.push({
        pc: i,
        code: "OPCODE_CAPABILITY_DENIED",
        message: `${ins.op} (0x${spec.byte.toString(16).toUpperCase().padStart(2, "0")}) denied by ${allowedOpcodes.name}`,
      });
    }
    if (ins.op === "PUSH" && !Number.isFinite(ins.arg)) {
      violations.push({
        pc: i,
        code: "INVALID_OPERAND",
        message: `PUSH operand ${ins.arg} is not a finite number`,
      });
    }
    if ((ins.op === "LOAD" || ins.op === "STORE") && (ins.arg < 0 || ins.arg >= maxLocals || !Number.isInteger(ins.arg))) {
      violations.push({
        pc: i,
        code: "LOCAL_OUT_OF_BOX",
        message: `${ins.op} slot ${ins.arg} outside [0, ${maxLocals})`,
      });
    }
    if (ins.op === "JMP" || ins.op === "JZ") {
      if (!Number.isInteger(ins.arg) || ins.arg < 0 || ins.arg > len) {
        violations.push({
          pc: i,
          code: "JUMP_OUT_OF_BOX",
          message: `${ins.op} target ${ins.arg} outside [0, ${len}]`,
        });
      } else if (!allowBackwardJumps && ins.arg <= i) {
        violations.push({
          pc: i,
          code: "BACKWARD_JUMP_DENIED",
          message: `${ins.op} target ${ins.arg} <= pc ${i} (loops disallowed by policy)`,
        });
      }
    }
  }

  // Abstract DFS over control-flow graph tracking exact reachable stack depth intervals
  const seenDepths = new Map();
  let minDepth = 0;
  let maxDepth = 0;

  if (len > 0 && violations.every((v) => v.code !== "JUMP_OUT_OF_BOX" && v.code !== "UNKNOWN_OPCODE")) {
    const work = [[0, 0]];
    while (work.length > 0) {
      const [pc, depth] = work.pop();
      if (pc >= len) continue;
      let depthsAtPc = seenDepths.get(pc);
      if (!depthsAtPc) {
        depthsAtPc = new Set();
        seenDepths.set(pc, depthsAtPc);
      }
      if (depthsAtPc.has(depth)) continue;
      if (depthsAtPc.size > 4) {
        violations.push({
          pc,
          code: "UNBOUNDED_STACK_LOOP",
          message: `Unbounded stack growth detected at pc=${pc}`,
        });
        break;
      }
      depthsAtPc.add(depth);

      const ins = instructions[pc];
      const spec = BY_NAME.get(ins.op);
      if (depth < spec.pop) {
        violations.push({
          pc,
          code: "STATIC_STACK_UNDERFLOW",
          message: `${ins.op} requires ${spec.pop} item(s), abstract depth=${depth}`,
        });
        continue;
      }
      const nextDepth = depth - spec.pop + spec.push;
      minDepth = Math.min(minDepth, depth, nextDepth);
      maxDepth = Math.max(maxDepth, depth, nextDepth);
      if (nextDepth > maxStackDepth) {
        violations.push({
          pc,
          code: "STACK_OVERFLOW_BOX",
          message: `Abstract stack depth ${nextDepth} exceeds maxStackDepth=${maxStackDepth}`,
        });
        continue;
      }

      if (ins.op === "HALT") {
        continue;
      } else if (ins.op === "JMP") {
        work.push([ins.arg, nextDepth]);
      } else if (ins.op === "JZ") {
        work.push([pc + 1, nextDepth]);
        work.push([ins.arg, nextDepth]);
      } else {
        work.push([pc + 1, nextDepth]);
      }
    }
  }

  return {
    ok: violations.length === 0,
    policyName: allowedOpcodes.name,
    instructionCount: len,
    stackEnvelope: [minDepth, maxDepth],
    maxStackDepth,
    maxLocals,
    maxSteps,
    violations,
  };
}

export function runBoxedAsm(program, policy = {}) {
  // Verify and execute one frozen copy, so what runs is exactly what was checked (no getters, no mutation
  // between the check and the run).
  const source = Array.isArray(program) ? program : (program && program.instructions) || [];
  const instructions = Object.freeze(
    Array.from(source, (ins) => Object.freeze({ pc: ins.pc, op: ins.op, byte: ins.byte, arg: ins.arg })),
  );
  const verification = verifyAsmBox(instructions, policy);
  if (!verification.ok) {
    const first = verification.violations[0];
    throw new Error(`ASM_BOX_REJECTED (${first.code} at pc=${first.pc}): ${first.message}`);
  }

  const memoryBytes = policy.memoryBytes ?? 256;
  const maxSteps = policy.maxSteps ?? 2000;
  const maxLocals = policy.maxLocals ?? 16;

  const stack = [];
  const locals = new Array(maxLocals).fill(0);
  const memory = new Uint8Array(memoryBytes);
  const view = new DataView(memory.buffer);
  const output = [];

  let pc = 0;
  let steps = 0;
  let halted = false;

  while (!halted && pc < instructions.length) {
    if (steps >= maxSteps) {
      throw new Error(`ASM_BOX_TRAP (STEP_LIMIT): exceeded maxSteps=${maxSteps}`);
    }
    const ins = instructions[pc];
    let nextPc = pc + 1;
    switch (ins.op) {
      case "NOP": break;
      case "HALT": halted = true; break;
      case "PUSH": stack.push(ins.arg); break;
      case "POP": stack.pop(); break;
      case "DUP": stack.push(stack[stack.length - 1]); break;
      case "SWAP": {
        const b = stack.pop(); const a = stack.pop(); stack.push(b, a); break;
      }
      case "ADD": { const b = stack.pop(); const a = stack.pop(); stack.push(a + b); break; }
      case "SUB": { const b = stack.pop(); const a = stack.pop(); stack.push(a - b); break; }
      case "MUL": { const b = stack.pop(); const a = stack.pop(); stack.push(a * b); break; }
      case "DIV": {
        const b = stack.pop(); const a = stack.pop();
        if (b === 0) throw new Error(`ASM_BOX_TRAP (DIV_BY_ZERO at pc=${pc})`);
        stack.push(a / b); break;
      }
      case "EQ": { const b = stack.pop(); const a = stack.pop(); stack.push(a === b ? 1 : 0); break; }
      case "LT": { const b = stack.pop(); const a = stack.pop(); stack.push(a < b ? 1 : 0); break; }
      case "JMP": nextPc = ins.arg; break;
      case "JZ": { if (stack.pop() === 0) nextPc = ins.arg; break; }
      case "LOAD": stack.push(locals[ins.arg]); break;
      case "STORE": locals[ins.arg] = stack.pop(); break;
      case "M_LOAD": {
        const addr = stack.pop() | 0;
        if (addr < 0 || addr + 4 > memoryBytes) throw new Error(`ASM_BOX_TRAP (MEM_OOB addr=${addr})`);
        stack.push(view.getInt32(addr, true));
        break;
      }
      case "M_STORE": {
        const addr = stack.pop() | 0;
        const val = stack.pop() | 0;
        if (addr < 0 || addr + 4 > memoryBytes) throw new Error(`ASM_BOX_TRAP (MEM_OOB addr=${addr})`);
        view.setInt32(addr, val, true);
        break;
      }
      case "EMIT": output.push(stack.pop()); break;
    }
    pc = nextPc;
    steps += 1;
  }

  return { ok: true, verification, steps, stack, output, top: stack[stack.length - 1] };
}
