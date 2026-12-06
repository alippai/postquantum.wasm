import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import wabt from "wabt";

import { checkNativeOpcode } from "../../scripts/native-audit.mjs";
import { parseWat, readReleaseWasm } from "../../scripts/wasm-inspection.mjs";

// Indices of secret parameters. Pointers, lengths, rates and loop bounds are
// public in these kernels. Contents read through a pointer are always secret.
const audited = new Map(Object.entries({
  keccak_toggle_lanes: [],
  keccak_absorb_blocks: [],
  keccak_p1600_24: [],
  keccak_p1600_24x2: [],
  ml_div_q: [0],
  ml_mod: [0],
  ml_reduce_once: [0],
  ml_reduce8: [0],
  ml_twiddle8: [0],
  ml_mod4: [0],
  ml_product: [],
  ml_encode: [],
  dsa_reduce: [0],
  dsa_fold: [0],
  dsa_reduce4: [0],
  dsa_mul4: [0, 1],
  dsa_mont4: [0, 1],
  dsa_butterfly4: [0, 1, 2],
  dsa_high4: [0],
  dsa_low4: [0, 1],
  dsa_pack_high: [],
  select_masked: [0, 1, 2],
  kem_select: [3],
  sig_equal: [],
  sig_copy_if: [3],
  kem_gf_mul: [0, 1],
  hqc_clmul128: [1, 2],
  frodo_dot: [1],
  frodo_dot_pair: [2, 3],
  frodo_add_a_pair: [],
}).map(([name, secret]) => ["$" + name, secret]));

// These arithmetic helpers are straight-line and use no Wasm memory.
const registerOnly = new Set([
  "$ml_div_q", "$ml_mod", "$ml_reduce_once", "$ml_reduce8", "$ml_twiddle8", "$ml_mod4",
  "$dsa_reduce", "$dsa_fold", "$dsa_reduce4", "$dsa_mul4", "$dsa_mont4", "$select_masked",
  "$dsa_high4", "$dsa_low4",
]);
const straightLine = new Set([...registerOnly, "$kem_select"]);

const forbiddenWasm = /^(?:i(?:32|64)\.(?:div|rem)_[su]|memory\.grow|[if]\d+x\d+\.relaxed_\w+|(?:return_)?call_(?:ref|indirect))$/;
const unaryWasm = new Set([
  "any_true", "eqz", "extend_i32_u", "extend_low_i8x16_u", "extend_low_i16x8_u",
  "extract_lane", "neg", "splat", "wrap_i64",
]);
const binaryWasm = new Set([
  "add", "and", "andnot", "dot_i16x8_s", "eq", "extmul_high_i32x4_u", "extmul_low_i32x4_u", "ge_u", "gt_s", "gt_u",
  "lt_u", "min_u", "mul", "ne", "or", "q15mulr_sat_s", "replace_lane", "rotl", "shl", "shr_s", "shr_u", "shuffle", "sub", "xor",
]);

function checkWasmInstructions(expression, label = "module") {
  const [op, ...operands] = expression;
  if (op === "func" && operands[0]?.startsWith?.("$")) label = operands[0];
  assert.ok(!forbiddenWasm.test(op), `${label}: forbidden Wasm instruction ${op}`);
  for (const child of operands.filter(Array.isArray)) checkWasmInstructions(child, label);
}

function resolveIndex(reference, entries) {
  assert.equal(typeof reference, "string", "missing folded operand");
  const index = /^\d+$/.test(reference) ? Number(reference) : entries.indexOf(reference);
  assert.ok(index >= 0 && index < entries.length, `unknown reference ${reference}`);
  return index;
}

function localNames(declarations) {
  return declarations.flatMap(([, first, ...rest]) => first.startsWith("$")
    ? [first] : [first, ...rest].map(() => undefined));
}

function checkDataflow(fields, policy) {
  const functions = fields.filter(field => field[0] === "func");
  const names = functions.map(field => field[1]);
  const globals = fields.filter(field => field[0] === "global");
  const globalNames = globals.map(field => field[1]);

  for (const [name, secretParameters] of policy) {
    const [, , ...body] = functions[resolveIndex(name, names)];
    const params = localNames(body.filter(node => node[0] === "param"));
    const locals = [...params, ...localNames(body.filter(node => node[0] === "local"))];
    for (const index of secretParameters) assert.ok(index < params.length, `${name}: invalid secret parameter ${index}`);
    const secret = new Set(secretParameters);
    const statements = body.filter(node => !["type", "param", "result", "local", "export"].includes(node[0]));

    const publicValue = (value, use) => assert.ok(!value, `${name}: secret-dependent ${use}`);
    const check = ([op, ...operands]) => {
      const children = operands.filter(Array.isArray);
      const evaluate = (count = children.length) => {
        assert.equal(children.length, count, `${name}: unsupported stack operands for ${op}`);
        return children.map(check);
      };
      switch (op) {
        case "local.get": return secret.has(resolveIndex(operands[0], locals));
        case "local.set":
        case "local.tee": {
          const [value] = evaluate(1);
          if (value) secret.add(resolveIndex(operands[0], locals));
          return value;
        }
        case "global.get": {
          const field = globals[resolveIndex(operands[0], globalNames)];
          assert.ok(field.includes("i32") && field.at(-1)[0] === "i32.const", `${name}: unclassified global ${operands[0]}`);
          return false;
        }
        case "if": {
          const conditions = children.filter(node => !["then", "else", "result"].includes(node[0]));
          assert.equal(conditions.length, 1, `${name}: unsupported if operands`);
          publicValue(check(conditions[0]), "branch (if)");
          return children.filter(node => ["then", "else"].includes(node[0])).map(check).some(Boolean);
        }
        case "br_if":
          publicValue(evaluate(1)[0], "branch (br_if)");
          return false;
        case "br": return evaluate(0).some(Boolean);
        case "drop":
          evaluate(1);
          return false;
        case "nop": return evaluate(0).some(Boolean);
        case "block":
        case "loop":
        case "then":
        case "else":
        case "return": return children.filter(node => node[0] !== "result").map(check).some(Boolean);
        case "call": {
          const callee = names[resolveIndex(operands[0], names)];
          const classified = policy.get(callee);
          assert.ok(classified, `${name}: unaudited callee ${callee}`);
          const parameters = functions[names.indexOf(callee)].slice(2);
          const count = localNames(parameters.filter(node => node[0] === "param")).length;
          evaluate(count).forEach((value, index) => {
            if (!classified.includes(index)) publicValue(value, `public argument ${index} to ${callee}`);
          });
          return true;
        }
        case "select": {
          const values = children.filter(node => node[0] !== "result");
          assert.equal(values.length, 3, `${name}: unsupported stack operands for select`);
          const [yes, no, condition] = values.map(check);
          publicValue(condition, "select condition");
          return yes || no;
        }
        case "v128.bitselect": return evaluate(3).some(Boolean);
      }

      if (/^(?:i32|i64|v128)\.load/.test(op)) {
        publicValue(evaluate(1)[0], `memory address (${op})`);
        return true;
      }
      if (/^(?:i32|i64|v128)\.store/.test(op)) {
        publicValue(evaluate(2)[0], `memory address (${op})`);
        return false;
      }
      if (/^(?:i32|i64|v128)\.const$/.test(op)) return false;
      const operation = op.match(/^(?:i32|i64|v128|i8x16|i16x8|i32x4|i64x2)\.(\w+)$/)?.[1];
      if (operation) {
        if (unaryWasm.has(operation)) return evaluate(1)[0];
        if (binaryWasm.has(operation)) return evaluate(2).some(Boolean);
      }
      assert.fail(`${name}: unsupported instruction ${op}`);
    };

    // Monotonic over-approximation across both arms and every loop back-edge.
    // Once a local can contain a secret, it stays tainted in later passes.
    let count;
    do {
      count = secret.size;
      statements.forEach(check);
    } while (secret.size !== count);
  }
}

function* nativeBodies(disassembly) {
  for (const section of disassembly.split("--- WebAssembly code ---")) {
    if (!/^kind: wasm function\r?$/m.test(section)) continue;
    const index = Number(section.match(/^index: (\d+)\r?$/m)?.[1]);
    const compiler = section.match(/^compiler: (\w+)\r?$/m)?.[1];
    const [, size, text] = section.split(/^Instructions \(size = (\d+)\)\r?$/m);
    assert.ok(Number.isInteger(index) && compiler && text, "unexpected V8 code section");
    const instructions = [];
    let bytes = 0;
    for (const line of text.split(/\r?\n/)) {
      if (/^(?:Source positions|Safepoints|RelocInfo|Protected instructions|Inlined functions)/.test(line)) break;
      const match = line.match(/^\s*(?:0x)?[\da-f]{8,}\s+([\da-f]+)\s+([\da-f]+)\s+(?:REX\.W\s+)?([a-z][\w.]*)\s*(.*)$/i);
      if (match) {
        const [, offset, encoding, mnemonic, operands] = match;
        assert.equal(Number.parseInt(offset, 16), bytes, `native disassembly gap in function ${index}`);
        assert.equal(encoding.length % 2, 0, `incomplete instruction in function ${index}`);
        bytes += encoding.length / 2;
        instructions.push({ mnemonic: mnemonic.toLowerCase(), operands: operands.trim() });
      }
    }
    assert.ok(instructions.length > 0, `missing native instructions for function ${index}`);
    assert.equal(bytes, Number(size), `incomplete native disassembly for function ${index}`);
    yield { index, compiler, instructions };
  }
}

const optimizingCompiler = /^Turbo(?:Fan|shaft)$/i;

function nativeFunctions(disassembly, expectedCompiler) {
  const result = new Map();
  for (const { index, compiler, instructions } of nativeBodies(disassembly)) {
    assert.match(compiler, expectedCompiler, `unexpected V8 compiler for function ${index}: ${compiler}`);
    assert.ok(!result.has(index), `duplicate V8 code for function ${index}`);
    result.set(index, instructions);
  }
  return result;
}

function checkNative(instructions, label, { branchless = false, noLinearMemory = false } = {}) {
  for (const [index, { mnemonic, operands }] of instructions.entries()) {
    checkNativeOpcode(mnemonic, operands, label, process.arch);
    if (noLinearMemory && !/^lea[lq]?$/.test(mnemonic)) {
      // Stack slots, instruction-relative constants, and V8 isolate metadata.
      for (const [address] of operands.matchAll(/\[[^\]]+\]/g)) {
        assert.match(address, /^\[(?:rbp|rsp|rip|r13)(?:[-+](?:0x[\da-f]+|\d+))?\]$/i,
          `${label}: unexpected native memory operand ${address}`);
      }
    }
    if (!branchless || !/^(?:j(?!mp)\w+|loop\w*)$/.test(mnemonic)) continue;
    const previous = instructions[index - 1];
    const guard = previous && `${previous.mnemonic} ${previous.operands}`.replaceAll(", ", ",");
    const stackCheck = /^cmpq rsp,\[r13[-+]0x[\da-f]+\]$/i.test(guard) && /^(jna|jbe)$/.test(mnemonic);
    const interrupt = /^cmpb \[r13[-+]0x[\da-f]+\],0x0$/i.test(guard) && /^(jnz|jne)$/.test(mnemonic);
    assert.ok(stackCheck || interrupt, `${label}: unexpected branch ${mnemonic} after ${guard}`);
  }
}

function disassemble(flag, source, argument) {
  const listing = execFileSync(process.execPath, [flag, "--no-wasm-lazy-compilation", "--print-wasm-code",
    "-e", `new WebAssembly.Module(${source})`, argument],
  { encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
  return nativeFunctions(listing, flag === "--liftoff-only" ? /^Liftoff$/i : optimizingCompiler);
}

test("audit rejects secret branches, secret addresses and hardware division", () => {
  const policy = new Map([["$sample", [0]]]);
  const code = body => parseWat(`(module (func $sample (param $data i32) ${body}))`).slice(1);
  assert.throws(() => checkDataflow(code("(if (local.get 0) (then (nop)))"), policy), /secret-dependent branch/);
  assert.throws(() => checkDataflow(code("(drop (select (i32.const 1) (i32.const 2) (local.get 0)))"), policy),
    /secret-dependent select condition/);
  assert.throws(() => checkDataflow(code("(drop (select (result v128) (v128.const i32x4 1 1 1 1) (v128.const i32x4 2 2 2 2) (local.get 0)))"), policy),
    /secret-dependent select condition/);
  assert.throws(() => checkDataflow(code("(i32.store (select (local.get 0) (i32.const 2) (i32.const 1)) (i32.const 0))"), policy),
    /secret-dependent memory address/);
  assert.throws(() => checkDataflow(code("(local $state i32) (loop (br_if 0 (local.get 1)) (local.set 1 (local.get 0)))"), policy), /secret-dependent branch/);
  assert.throws(() => checkDataflow(code("(i32.atomic.load (local.get 0))"), policy), /unsupported instruction/);
  assert.throws(() => checkWasmInstructions(parseWat("(module (func (drop (i32.rem_u (i32.const 1) (i32.const 2)))))")), /i32.rem_u/);
  assert.throws(() => checkNative([{ mnemonic: "movl", operands: "rax,[rbx+rcx*4]" }], "fixture", { noLinearMemory: true }), /unexpected native memory operand/);
});

test("Liftoff native divide and conditional branch fixtures", { skip: !["x64", "arm64"].includes(process.arch) }, async () => {
  const compiler = await wabt();
  const fixture = compiler.parseWat("audit-fixture.wat", `(module
    (memory 1)
    (func (param i32 i32) (result i32) (i32.rem_u (local.get 0) (local.get 1)))
    (func (param i32)
      (if (local.get 0)
        (then (i32.store (i32.const 0) (i32.const 1)))
        (else (i32.store (i32.const 0) (i32.const 2))
              (i32.store (i32.const 4) (i32.const 3))))))`);
  try {
    const { buffer } = fixture.toBinary({});
    const functions = disassemble("--liftoff-only", "Buffer.from(process.argv[1], 'base64')", Buffer.from(buffer).toString("base64"));
    assert.equal(functions.size, 2);
    assert.throws(() => checkNative(functions.get(0), "remainder fixture"), /fixture: (?:u?divl?|udiv)\b/);
    if (process.arch === "x64") {
      assert.throws(() => checkNative(functions.get(1), "branch fixture", { branchless: true }), /unexpected branch/);
    }
  } finally {
    fixture.destroy();
  }
});

test("production Wasm uses fixed schedules in audited kernels", async () => {
  const { fields } = await readReleaseWasm();
  for (const field of fields) checkWasmInstructions(field);
  checkDataflow(fields, audited);
});

test("both V8 tiers emit divide-free native code", { skip: !["x64", "arm64"].includes(process.arch) }, async () => {
  const { fields, release } = await readReleaseWasm();
  const names = fields.filter(field => field[0] === "func").map(field => field[1]);
  for (const [tier, flag] of [["Liftoff", "--liftoff-only"], ["optimizing", "--no-liftoff"]]) {
    const functions = disassemble(flag, "require('node:fs').readFileSync(process.argv[1])", fileURLToPath(release));
    assert.equal(functions.size, names.length, `${tier}: missing or extra function bodies`);
    for (const [index, name] of names.entries()) {
      assert.ok(functions.has(index), `${tier}: missing native code for ${name}`);
      checkNative(functions.get(index), `${tier} ${name} [${index}]`, {
        branchless: process.arch === "x64" && straightLine.has(name),
        noLinearMemory: process.arch === "x64" && registerOnly.has(name),
      });
    }
    console.log(`${tier}: checked ${functions.size} native function bodies`);
  }
});

test("warmed V8 code remains divide-free with feedback-guided inlining", {
  skip: !["x64", "arm64"].includes(process.arch) || Number(process.versions.node.split(".")[0]) < 24,
}, async () => {
  const { fields, release } = await readReleaseWasm();
  const names = fields.filter(field => field[0] === "func").map(field => field[1]);
  const listing = execFileSync(process.execPath, [
    "--wasm-sync-tier-up", "--wasm-tiering-budget=10000", "--trace-wasm-inlining", "--print-wasm-code",
    fileURLToPath(new URL("./codegen-warmup.mjs", import.meta.url)), fileURLToPath(release),
  ], { encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
  assert.match(listing, /inlining direct call #\d+ to function \d+/, "no feedback-guided inlining observed");
  const warmed = new Set();
  const profile = new Set(["$keccak_absorb_blocks", "$ml_butterflies8", "$dsa_butterflies4"]);
  for (const { index, compiler, instructions } of nativeBodies(listing)) {
    if (!optimizingCompiler.test(compiler)) continue;
    const name = names[index];
    assert.ok(index >= 0 && index < names.length, `unknown warmed function ${index}`);
    checkNative(instructions, `warmed ${name} [${index}]`, {
      branchless: process.arch === "x64" && straightLine.has(name),
      noLinearMemory: process.arch === "x64" && registerOnly.has(name),
    });
    warmed.add(name);
    if (profile.has(name)) {
      const calls = instructions.filter(({ mnemonic }) => /^(?:call|bl|blr)$/.test(mnemonic)).length;
      const stackOperands = instructions.filter(({ operands }) => /\[(?:rbp|rsp|fp|sp|x29)\b/.test(operands)).length;
      console.log(`${name}: ${calls} call instructions, ${stackOperands} stack-relative instructions`);
    }
  }
  for (const name of ["$ml_decapsulate", "$dsa_sign_trial", "$keccak_absorb_blocks"]) {
    assert.ok(warmed.has(name), `missing warmed code for ${name}`);
  }
  console.log(`warmed: checked ${warmed.size} optimized functions`);
});
