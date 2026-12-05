import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import wabt from "wabt";

const release = new URL("../dist/shake256.wasm", import.meta.url);
const withNames = new URL("../dist/shake256-codegen.wasm", import.meta.url);

function withoutCustomSections(binary) {
  const chunks = [binary.subarray(0, 8)];
  for (let start = 8; start < binary.length;) {
    let cursor = start + 1;
    let size = 0;
    let shift = 0;
    let byte;
    do {
      assert.ok(cursor < binary.length && shift < 35, "invalid Wasm section size");
      byte = binary[cursor++];
      size += (byte & 127) * 2 ** shift;
      shift += 7;
    } while (byte & 128);
    const end = cursor + size;
    assert.ok(end <= binary.length, "truncated Wasm section");
    if (binary[start] !== 0) chunks.push(binary.subarray(start, end));
    start = end;
  }
  return Buffer.concat(chunks);
}

// Read WABT's generated folded text. Quoted strings and comments are tokens,
// so data in them cannot look like an instruction.
export function parseWat(text) {
  const stack = [[]];
  const tokens = text.matchAll(/"(?:\\.|[^"\\])*"|\(;[\s\S]*?;\)|;;[^\r\n]*|[()]|[^\s()]+/g);
  for (const [token] of tokens) {
    if (token.startsWith(";;") || token.startsWith("(;")) continue;
    if (token === "(") stack.push([]);
    else if (token === ")") {
      assert.ok(stack.length > 1, "unbalanced folded WAT");
      const expression = stack.pop();
      stack.at(-1).push(expression);
    } else stack.at(-1).push(token);
  }
  assert.equal(stack.length, 1, "unbalanced folded WAT");
  assert.equal(stack[0].length, 1);
  assert.equal(stack[0][0][0], "module");
  return stack[0][0];
}

export async function readReleaseWasm() {
  const [production, named] = await Promise.all([readFile(release), readFile(withNames)]);
  assert.deepEqual(WebAssembly.Module.imports(new WebAssembly.Module(production)), []);
  assert.ok(withoutCustomSections(named).equals(withoutCustomSections(production)),
    "debug names must describe the production instructions");
  const compiler = await wabt();
  const module = compiler.readWasm(named, { readDebugNames: true });
  try {
    const fields = parseWat(module.toText({ foldExprs: true, inlineExport: false })).slice(1).filter(Array.isArray);
    return { fields, release };
  } finally {
    module.destroy();
  }
}
