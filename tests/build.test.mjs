import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

test("only the fixture build exposes deterministic test helpers", async () => {
  const [release, fixtures] = await Promise.all(["shake256.wasm", "shake256-test.wasm"].map(async name =>
    WebAssembly.compile(await readFile(new URL("../dist/" + name, import.meta.url)))
  ));
  assert.deepEqual(WebAssembly.Module.imports(release), []);
  const exports = WebAssembly.Module.exports(release);
  assert.ok(exports.every(({ name }) => !name.includes("_test_")));
  const helpers = ["hqc_test_clmul128", "xmss_test_initial_key", "xmss_test_sign_at"];
  const ordered = items => items.map(({ name, kind }) => `${kind} ${name}`).sort();
  assert.deepEqual(ordered(WebAssembly.Module.exports(fixtures)), ordered([
    ...exports, ...helpers.map(name => ({ name, kind: "function" })),
  ]));
});
