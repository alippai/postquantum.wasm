import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { checkNativeOpcode } from "./native-audit.mjs";
import { readReleaseWasm } from "./wasm-inspection.mjs";

const { fields, release } = await readReleaseWasm();
const names = fields.filter(field => field[0] === "func").map(field => field[1]);
const wasmtime = process.env.PQW_WASMTIME || "wasmtime";
const fixture = new URL("../dist/cranelift-division.wat", import.meta.url);
await writeFile(fixture, "(module (func (param i32 i32) (result i32) (i32.div_u (local.get 0) (local.get 1))))\n");

function compileAndDisassemble(input, target, level, filename) {
  const output = fileURLToPath(new URL(`../dist/${filename}.cwasm`, import.meta.url));
  execFileSync(wasmtime, ["compile", "-C", "cache=n", "-C", "compiler=cranelift", "--target", target,
    "-O", `opt-level=${level}`, "-o", output, fileURLToPath(input)], { stdio: "inherit" });
  const listing = execFileSync(wasmtime, ["objdump", "--color", "never", "--bytes", "--addresses", output],
    { encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
  const code = new Map();
  const headers = [...listing.matchAll(/^([\da-f]+) wasm\[0\]::function\[(\d+)\][^\r\n]*:\r?$/gmi)];
  for (const [i, header] of headers.entries()) {
    const [, start, index] = header;
    const body = listing.slice(header.index + header[0].length, headers[i + 1]?.index);
    const instructions = [];
    let cursor = Number.parseInt(start, 16);
    // objdump puts bytes beyond the ninth on a continuation line.
    for (const [, address, bytes, mnemonic, operands, continued = ""] of body.matchAll(
      /^[ \t]*([\da-f]+):[ \t]+((?:[\da-f]{2}[ \t]+)+)([a-z.][\w.]*)[ \t]*([^\r\n]*)(?:\r?\n([ \t]+(?:[\da-f]{2}[ \t]+)*[\da-f]{2}[ \t]*))?\r?$/gmi)) {
      assert.equal(Number.parseInt(address, 16), cursor, `Cranelift disassembly gap in function ${index}`);
      cursor += (bytes + continued).trim().split(/[ \t]+/).length;
      instructions.push([mnemonic.toLowerCase(), operands.trim()]);
    }
    assert.ok(instructions.length && !code.has(Number(index)), `invalid Cranelift body ${index}`);
    code.set(Number(index), instructions);
  }
  return code;
}

for (const [arch, prefix] of [["x64", "x86_64"], ["arm64", "aarch64"]]) {
  const target = `${prefix}-unknown-linux-gnu`;
  const negative = compileAndDisassemble(fixture, target, 0, `cranelift-${arch}-fixture`);
  assert.equal(negative.size, 1);
  assert.throws(() => {
    for (const [mnemonic, args] of negative.get(0)) checkNativeOpcode(mnemonic, args, "division fixture", arch);
  }, /division fixture: (?:divl?|udiv)\b/);

  for (const level of [0, 2]) {
    const code = compileAndDisassemble(release, target, level, `cranelift-${arch}-O${level}`);
    assert.equal(code.size, names.length, `missing Cranelift bodies for ${target} O${level}`);
    for (const [index, name] of names.entries()) {
      const instructions = code.get(index);
      assert.ok(instructions, `missing Cranelift function ${index}`);
      for (const [mnemonic, args] of instructions) checkNativeOpcode(mnemonic, args, `${target} O${level} ${name}`, arch);
    }
    console.log(`Cranelift ${target} O${level}: checked ${code.size} native bodies`);
  }
}
