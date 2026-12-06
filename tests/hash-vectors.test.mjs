import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { instantiateShake256 } from "../src/shake256.mjs";
import { suites, validateSuite } from "./validation.mjs";

const root = new URL("../", import.meta.url);
const api = await instantiateShake256(await readFile(new URL("dist/shake256.wasm", root)));

for (const suite of suites) {
  test(`${suite.label} (${suite.count} NIST checks)`, async () => {
    const response = await readFile(new URL(suite.path, root), "utf8");
    const result = validateSuite(api, suite, response);
    assert.equal(result.failed, 0, result.firstFailure);
    assert.equal(result.blocked, 0);
    assert.equal(result.passed, suite.count);
  });
}
