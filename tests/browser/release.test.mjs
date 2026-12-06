import assert from "node:assert/strict";
import { once } from "node:events";
import { after, before, test } from "node:test";
import { chromium, firefox, webkit } from "playwright-core";
import { server } from "../../scripts/serve.mjs";
import { suites } from "../validation.mjs";

const engines = { chromium, firefox, webkit };
const name = process.env.PQW_BROWSER ?? "chromium";
let browser;
let page;

before(async () => {
  assert.ok(Object.hasOwn(engines, name), `Unknown browser: ${name}`);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  browser = await engines[name].launch({ executablePath: process.env.PQW_BROWSER_PATH });
  page = await browser.newPage();
  await page.goto(`http://127.0.0.1:${server.address().port}/tests/`);
});

after(async () => {
  try {
    await browser?.close();
  } finally {
    if (server.listening) await new Promise(resolve => server.close(resolve));
  }
});

test(`${name} runs every NIST hash suite on the validation page`, async () => {
  const status = page.locator('#status:is([data-state="passed"], [data-state="failed"], [data-state="error"])');
  await status.waitFor({ timeout: 90_000 });
  assert.equal(await status.getAttribute("data-state"), "passed", await status.textContent());
  const rows = await page.locator("#results tr").evaluateAll(rows =>
    rows.map(row => Array.from(row.cells, cell => cell.textContent))
  );
  assert.deepEqual(rows, suites.map(suite => [suite.label, String(suite.count), "0", "0", "—"]));
});

test(`${name} signs, verifies, and decapsulates through the public adapters`, async () => {
  const result = await page.evaluate(async () => {
    const { instantiateShake256 } = await import("/src/shake256.mjs");
    const { createMlDsa87 } = await import("/src/ml-dsa-87.mjs");
    const { createKem } = await import("/src/kem.mjs");
    const hash = await instantiateShake256(await (await fetch("/dist/shake256.wasm")).arrayBuffer());
    const message = new TextEncoder().encode("browser round trip");
    const dsa = createMlDsa87(hash);
    const signer = dsa.keyGen();
    const signature = dsa.sign(message, signer.secretKey);
    const valid = dsa.verify(message, signature, signer.publicKey);
    message[0] ^= 1;
    const altered = dsa.verify(message, signature, signer.publicKey);
    const kem = createKem(hash, "ML-KEM-1024");
    const keys = kem.keyGen();
    const { ciphertext, sharedSecret } = kem.encapsulate(keys.publicKey);
    const secret = kem.decapsulate(ciphertext, keys.secretKey);
    return { valid, altered, sameSecret: secret.length === 32 && sharedSecret.length === 32 &&
      secret.every((value, index) => value === sharedSecret[index]) };
  });
  assert.deepEqual(result, { valid: true, altered: false, sameSecret: true });
});
