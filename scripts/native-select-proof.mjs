import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";

export function nativeSelectCertificate(fields, releasePath) {
  const functions = fields.filter(([kind]) => kind === "func");
  const index = functions.findIndex(([, name]) => name === "$select_masked");
  assert.ok(index >= 0);
  const dump = execFileSync(process.execPath, ["--no-liftoff", "--no-wasm-lazy-compilation",
    "--print-wasm-code-function-index=" + index, "-e",
    "new WebAssembly.Module(require('node:fs').readFileSync(process.argv[1]))", releasePath], { encoding: "utf8" });
  assert.match(dump, new RegExp("^index: " + index + "\\s*$", "m"));
  assert.match(dump, /^compiler: TurboFan\s*$/m);
  const [, size, lines] = dump.match(/Instructions \(size = (\d+)\)\r?\n([\s\S]*?)\r?\n\r?\n/) ?? [];
  assert.ok(lines, "missing native instructions");
  let hex = "";
  for (const line of lines.split(/\r?\n/)) {
    const match = /^\s*(?:0x)?[\da-f]+\s+([\da-f]+)\s+((?:[\da-f]{2})+)\s/i.exec(line);
    assert.ok(match && Number.parseInt(match[1], 16) === hex.length / 2, "noncontiguous native dump");
    hex += match[2].toLowerCase();
  }
  assert.equal(hex.length, Number(size) * 2);
  // Fixed pushes of frame pointer, frame tag and instance register, followed
  // by stack restoration, pop rbp and ret. Trailing alignment NOPs are dead.
  const frame = /^554889e56a3056((?:[\da-f]{4})+)488be55dc3(?:90)*$/.exec(hex);
  assert.ok(frame, "unmodeled x64 leaf frame");
  const bytes = Array.from(Buffer.from(frame[1], "hex"));
  return `import NativeSelect
open X64Select
def instructions : List Nat := [${bytes.join(", ")}]
theorem native_select_correct (yes no : Word) (other : Registers) (condition : Word)
    (valid : condition = 0 ∨ condition = 1) :
    execute (entry yes no condition other) instructions = some (if condition = 1 then yes else no) := by
  rcases valid with rfl | rfl <;> simp [execute, instructions, entry] <;> bv_decide
`;
}
