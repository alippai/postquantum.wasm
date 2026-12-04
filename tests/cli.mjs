import { readFile } from "node:fs/promises";
import { instantiateShake256 } from "../src/shake256.mjs";
import { suites, summarize, validateSuite } from "./validation.mjs";

const root = new URL("../", import.meta.url);
try {
  const api = await instantiateShake256(await readFile(new URL("dist/shake256.wasm", root)));
  const results = [];

  for (const suite of suites) {
    const response = await readFile(new URL(suite.path, root), "utf8");
    const result = validateSuite(api, suite, response);
    results.push(result);
    console.log(`${result.label} | ${result.passed} passed, ${result.failed} failed, ${result.blocked} blocked`);
    if (result.firstFailure) console.log(`  ${result.firstFailure}`);
  }

  const { passed, failed, blocked } = summarize(results);
  console.log(`\nNIST SHAKE256 | ${passed} passed, ${failed} failed, ${blocked} blocked`);
  if (failed || blocked) process.exitCode = 1;
} catch (error) {
  console.error(`SHAKE256 test setup failed. ${error.message}`);
  process.exitCode = 2;
}
