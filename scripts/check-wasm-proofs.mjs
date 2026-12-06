import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { keccakCertificate } from "./keccak-proof.mjs";
import { nativeSelectCertificate } from "./native-select-proof.mjs";
import { readReleaseWasm } from "./wasm-inspection.mjs";

const { fields, release } = await readReleaseWasm();
const functions = fields.filter(field => field[0] === "func");
const globals = fields.filter(field => field[0] === "global");

function operands(node, opcode, count) {
  assert.ok(Array.isArray(node) && node[0] === opcode && node.length === count + 1,
    `expected ${opcode} with ${count} operands, got ${JSON.stringify(node)}`);
  return node.slice(1);
}

function natural(token) {
  assert.match(token, /^\d+$/);
  return BigInt(token);
}

function constant(node, opcode) {
  const [token] = operands(node, opcode, 1);
  return natural(token);
}

function indexed(entries, token) {
  const entry = entries[Number(natural(token))];
  assert.ok(entry, `invalid Wasm index ${token}`);
  return entry;
}

function body(fn) {
  const [, , type, ...instructions] = fn;
  operands(type, "type", 1);
  return instructions;
}

function functionNamed(name) {
  const fn = functions.find(field => field[1] === name);
  assert.ok(fn, `release Wasm is missing ${name}`);
  return fn;
}

function i32Constant(node) {
  if (node[0] === "global.get") {
    const [index] = operands(node, "global.get", 1);
    const [name, type, value] = operands(indexed(globals, index), "global", 3);
    assert.equal(type, "i32", `${name} must be immutable i32`);
    return i32Constant(value);
  }
  const value = constant(node, "i32.const");
  assert.ok(value < 2n ** 32n, "expected an unsigned Wasm i32");
  return value;
}

// Translate only workspaces made up of zero fills and calls to similarly
// restricted helpers. Any new instruction, branch, or dynamic address fails.
function zeroFills(fn, chain = []) {
  const name = fn[1];
  assert.ok(!chain.includes(name), `recursive wipe: ${name}`);
  return body(fn).flatMap(node => {
    if (node[0] === "call") {
      const [index] = operands(node, "call", 1);
      return zeroFills(indexed(functions, index), [...chain, name]);
    }
    const [start, value, length] = operands(node, "memory.fill", 3);
    assert.equal(i32Constant(value), 0n, `${name} must fill with zero`);
    return [[i32Constant(start), i32Constant(length)]];
  });
}

function unaryI32Result(name) {
  const instructions = body(functionNamed(name));
  assert.equal(instructions.length, 3);
  const [param, result, expression] = instructions;
  assert.equal(param[0], "param");
  assert.deepEqual(param.slice(2), ["i32"]);
  assert.deepEqual(result, ["result", "i32"]);
  return expression;
}

const quotient = unaryI32Result("$ml_div_q");
const [shiftExpression] = operands(quotient, "i32.wrap_i64", 1);
const [multiplication, shift] = operands(shiftExpression, "i64.shr_u", 2);
const [extension, multiplier] = operands(multiplication, "i64.mul", 2);
const [input] = operands(extension, "i64.extend_i32_u", 1);
assert.deepEqual(input, ["local.get", "0"]);
const reciprocal = constant(multiplier, "i64.const");
const shiftAmount = constant(shift, "i64.const");
assert.ok(reciprocal < 2n ** 64n && shiftAmount < 64n);

const [original, multiple] = operands(unaryI32Result("$ml_mod"), "i32.sub", 2);
const [modQuotient, modulus] = operands(multiple, "i32.mul", 2);
assert.deepEqual(original, input);
assert.deepEqual(modQuotient, quotient, "ML-KEM reduction must use the verified quotient");
assert.equal(i32Constant(modulus), 3329n);

const local = index => ["local.get", String(index)];
const word = value => ["i32.const", String(value)];
const splat32 = value => ["i32x4.splat", word(value)];
const splat16 = value => ["i16x8.splat", word(value)];

// Match every arithmetic operation and the lane order used to narrow the quotient.
const [, , , , ...packedMod] = body(functionNamed("$ml_mod4"));
const quotientHalf = half => ["i64x2.shr_u",
  [`i64x2.extmul_${half}_i32x4_u`, local(0), local(1)], word(shiftAmount)];
assert.deepEqual(packedMod, [
  ["local.set", "1", splat32(reciprocal)],
  ["local.set", "2", ["i8x16.shuffle", ...[0, 1, 2, 3, 8, 9, 10, 11, 16, 17, 18, 19, 24, 25, 26, 27].map(String),
    quotientHalf("low"), quotientHalf("high")]],
  ["i32x4.sub", local(0), ["i32x4.mul", local(2), splat32(3329)]],
]);

// The low-half modular multiply and signed correction apply identically to all eight lanes.
const [, , , , , ...twiddle] = body(functionNamed("$ml_twiddle8"));
assert.deepEqual(twiddle, [
  ["local.set", "3", ["i16x8.sub", ["i16x8.mul", local(0), local(1)],
    ["i16x8.mul", ["i16x8.q15mulr_sat_s", local(0), local(2)], splat16(3329)]]],
  ["i16x8.add", local(3), ["v128.and", ["i16x8.shr_s", local(3), word(15)], splat16(3329)]],
]);
const indexOfFunction = name => String(functions.indexOf(functionNamed(name)));
const scaledTable = String(globals.findIndex(field => field[1] === "$ml_zetas_scaled"));
const dst = ["i32.add", ["global.get", scaledTable], local(2)];
const roots = body(functionNamed("$ml_init")).at(-1);
assert.deepEqual(roots.find(node => node[0] === "i32.store16" && node[1]?.[1]?.[1] === scaledTable),
  ["i32.store16", dst, ["call", indexOfFunction("$ml_div_q"),
    ["i32.add", ["i32.shl", local(3), word(15)], word(1664)]]]);
const inverseScale = body(functionNamed("$ml_ntt")).at(-1);
assert.deepEqual(inverseScale[2]?.[2]?.[1]?.[2],
  ["call", indexOfFunction("$ml_twiddle8"), ["v128.load", local(0)], splat16(3303), splat16(32512)]);

// The Montgomery lift takes the low words of a*z to form m, then
// extracts the high words of a*z + m*q.
const montgomery = body(functionNamed("$dsa_mont4")).slice(7);
const wideProduct = (half, a, b) => ["i64x2.extmul_" + half + "_i32x4_u", local(a), local(b)];
assert.deepEqual(montgomery, [
  ["local.set", "5", splat32(8380417)],
  ["local.set", "2", wideProduct("low", 0, 1)],
  ["local.set", "3", wideProduct("high", 0, 1)],
  ["local.set", "4", ["i32x4.mul", splat32(-58728449), ["i32x4.mul", local(0), local(1)]]],
  ["local.set", "2", ["i64x2.add", local(2), wideProduct("low", 4, 5)]],
  ["local.set", "3", ["i64x2.add", local(3), wideProduct("high", 4, 5)]],
  ["local.set", "4", ["i8x16.shuffle",
    ...[4, 5, 6, 7, 12, 13, 14, 15, 20, 21, 22, 23, 28, 29, 30, 31].map(String), local(2), local(3)]],
  ["i32x4.min_u", local(4), ["i32x4.sub", local(4), local(5)]],
]);
assert.deepEqual(body(functionNamed("$dsa_init"))[4], ["local.set", "3", word(4193792)]);

// Match the unreduced forward butterfly and its one final fold. The stage
// lengths halve from 512 through 4, so the bound grows by q eight times.
const reduce4 = indexOfFunction("$dsa_reduce4");
assert.deepEqual(body(functionNamed("$dsa_reduce4")).at(-1),
  ["i32x4.min_u", local(0), ["i32x4.sub", local(0), splat32(8380417)]]);
const butterfly = body(functionNamed("$dsa_butterfly4")).slice(7);
assert.deepEqual(butterfly[0], ["local.set", "5", splat32(8380417)]);
assert.deepEqual(butterfly[1]?.at(-1), ["else",
  ["local.set", "1", ["call", indexOfFunction("$dsa_mont4"), local(2), local(1)]],
  ["local.set", "4", ["i32x4.sub", ["i32x4.add", local(0), local(5)], local(1)]],
]);
assert.deepEqual(butterfly[2]?.at(-1), ["else", ["i32x4.add", local(0), local(1)]]);
assert.deepEqual(butterfly[3], local(4));

const ntt = body(functionNamed("$dsa_ntt")).slice(9);
assert.deepEqual(ntt[0], ["local.set", "2", ["select", word(4), word(512), local(1)]]);
assert.equal(ntt[2]?.[0], "loop");
assert.deepEqual(ntt[2].slice(-2), [
  ["local.set", "2", ["select", ["i32.shl", local(2), word(1)], ["i32.shr_u", local(2), word(1)], local(1)]],
  ["br_if", "0", ["i32.and", ["i32.ge_u", local(2), word(4)], ["i32.le_u", local(2), word(512)]]],
]);
assert.deepEqual(ntt.at(-1), ["if", ["i32.eqz", local(1)],
  ["then", ["local.set", "5", ["i32.add", local(0), word(1024)]], ["loop",
    ["local.set", "7", ["v128.load", local(0)]],
    ["local.set", "8", ["i32x4.shr_u", local(7), word(23)]],
    ["local.set", "7", ["i32x4.add", ["v128.and", local(7), splat32(8388607)],
      ["i32x4.sub", ["i32x4.shl", local(8), word(13)], local(8)]]],
    ["v128.store", local(0), ["call", reduce4, local(7)]],
    ["local.set", "0", ["i32.add", local(0), word(16)]],
    ["br_if", "0", ["i32.lt_u", local(0), local(5)]],
  ]],
]);

// Both 16-byte stores must use the same byte mask and load both candidates.
const selection = body(functionNamed("$kem_select"));
assert.deepEqual(selection.slice(0, 5).map(([op, , type]) => [op, type]), [
  ["param", "i32"], ["param", "i32"], ["param", "i32"], ["param", "i32"], ["local", "v128"],
]);
function maskedStore(offset) {
  return ["v128.store", ...offset, local(0),
    ["v128.bitselect", ["v128.load", ...offset, local(1)], ["v128.load", ...offset, local(2)], local(4)]];
}
assert.deepEqual(selection.slice(5), [
  ["local.set", "4", ["i8x16.splat", ["i32.sub", ["i32.const", "0"], local(3)]]],
  maskedStore([]),
  maskedStore(["offset=16"]),
]);

const xmssExport = fields.find(field => field[0] === "export" && field[1] === '"xmss_destroy"');
assert.ok(xmssExport, "release Wasm is missing xmss_destroy");
const [xmssIndex] = operands(xmssExport[2], "func", 1);
const memories = fields.filter(field => field[0] === "memory");
assert.equal(memories.length, 1, "wipe proofs assume one Wasm32 memory");
const [minPages] = operands(memories[0], "memory", 1);
const minBytes = natural(minPages) * 65536n;

const fills = ranges => "[" + ranges.map(([start, length]) => `(${start}, ${length})`).join(", ") + "]";
const definitions = [
  `def reciprocal : Nat := ${reciprocal}`,
  `def shiftAmount : Nat := ${shiftAmount}`,
  `def minBytes : Nat := ${minBytes}`,
  `def sponge : List (Nat × Nat) := ${fills(zeroFills(functionNamed("$sponge_clear_workspace")))}`,
  `def pairScratch : List (Nat × Nat) := ${fills(zeroFills(functionNamed("$keccak_clear_pair_scratch")))}`,
  `def xmss : List (Nat × Nat) := ${fills(zeroFills(indexed(functions, xmssIndex)))}`,
];
const keccak = new URL("../dist/KeccakRelease.lean", import.meta.url);
await writeFile(keccak, keccakCertificate(fields));
const generated = new URL("../dist/ReleaseArtifact.lean", import.meta.url);
const output = new URL("../dist/ReleaseArtifact.olean", import.meta.url);
const dist = fileURLToPath(new URL("../dist/", import.meta.url));
await writeFile(generated, "-- Generated from the release Wasm by check-wasm-proofs.mjs.\n"
  + "namespace ReleaseArtifact\n" + definitions.join("\n") + "\nend ReleaseArtifact\n");
const lean = process.env.PQW_LEAN || "lean";
execFileSync(lean, ["--root=" + dist, "-o", fileURLToPath(output), fileURLToPath(generated)], { stdio: "inherit" });
execFileSync(lean, [fileURLToPath(new URL("../proofs/Release.lean", import.meta.url))], {
  stdio: "inherit",
  env: { ...process.env, LEAN_PATH: dist },
});
execFileSync(lean, ["-o", fileURLToPath(new URL("../dist/Keccak.olean", import.meta.url)),
  fileURLToPath(new URL("../proofs/Keccak.lean", import.meta.url))], { stdio: "inherit" });
execFileSync(lean, ["-o", fileURLToPath(new URL("../dist/Sponge.olean", import.meta.url)),
  fileURLToPath(new URL("../proofs/Sponge.lean", import.meta.url))], {
  stdio: "inherit", env: { ...process.env, LEAN_PATH: dist },
});
execFileSync(lean, [fileURLToPath(keccak)], {
  stdio: "inherit",
  env: { ...process.env, LEAN_PATH: dist },
});
console.log("Lean checked release Wasm Keccak, SHAKE256 streaming partitions, arithmetic, masked selection, and wipes");
if (process.arch === "x64") {
  const certificate = new URL("../dist/NativeSelectRelease.lean", import.meta.url);
  await writeFile(certificate, nativeSelectCertificate(fields, fileURLToPath(release)));
  execFileSync(lean, ["-o", fileURLToPath(new URL("../dist/NativeSelect.olean", import.meta.url)),
    fileURLToPath(new URL("../proofs/NativeSelect.lean", import.meta.url))], { stdio: "inherit" });
  execFileSync(lean, [fileURLToPath(certificate)], { stdio: "inherit", env: { ...process.env, LEAN_PATH: dist } });
  console.log("Lean checked the return value of V8's optimized x86-64 select_masked");
}
