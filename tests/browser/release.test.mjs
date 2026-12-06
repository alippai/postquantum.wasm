import assert from "node:assert/strict";
import * as crypto from "node:crypto";
import { once } from "node:events";
import { after, before, test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { chromium, firefox, webkit } from "playwright-core";
import { server } from "../../scripts/serve.mjs";
import { suites } from "../validation.mjs";
import { openSafariSession } from "./safari.mjs";

const engines = { chrome: chromium, chromium, firefox, webkit };
const name = process.env.PQW_BROWSER ?? "chromium";
let browser;
let page;

before(async () => {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  if (name === "safari") {
    browser = await openSafariSession();
    page = browser;
  } else {
    assert.ok(Object.hasOwn(engines, name), `Unknown browser: ${name}`);
    browser = await engines[name].launch({
      channel: name === "chrome" ? "chrome" : undefined,
      executablePath: process.env.PQW_BROWSER_PATH,
    });
    page = await browser.newPage();
  }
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
  const deadline = Date.now() + 90_000;
  let status;
  do {
    status = await page.evaluate(() => {
      const element = document.querySelector("#status");
      return { state: element.dataset.state, text: element.textContent };
    });
    if (["passed", "failed", "error"].includes(status.state)) break;
    await delay(200);
  } while (Date.now() < deadline);
  assert.equal(status.state, "passed", status.text);
  const rows = await page.evaluate(() =>
    Array.from(document.querySelectorAll("#results tr"), row => Array.from(row.cells, cell => cell.textContent))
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

test(`${name} verifies an OpenSSL signature and encapsulates to an OpenSSL key`, {
  skip: Number.parseInt(process.versions.node, 10) < 24 && "Requires Node.js with native ML-KEM",
}, async () => {
  const message = crypto.randomBytes(32);
  const signer = crypto.generateKeyPairSync("ml-dsa-87");
  const recipients = ["ML-KEM-768", "ML-KEM-1024"].map(algorithm => ({
    algorithm, ...crypto.generateKeyPairSync(algorithm.toLowerCase()),
  }));
  const raw = key => Array.from(Buffer.from(key.export({ format: "jwk" }).pub, "base64url"));
  const exchange = await page.evaluate(async input => {
    const { instantiateShake256 } = await import("/src/shake256.mjs");
    const { createMlDsa87 } = await import("/src/ml-dsa-87.mjs");
    const { createKem } = await import("/src/kem.mjs");
    const wasm = await instantiateShake256(await (await fetch("/dist/shake256.wasm")).arrayBuffer());
    const valid = createMlDsa87(wasm).verify(
      Uint8Array.from(input.message), Uint8Array.from(input.signature), Uint8Array.from(input.signer),
    );
    const encapsulations = input.recipients.map(({ algorithm, publicKey }) => {
      const kem = createKem(wasm, algorithm);
      const { ciphertext, sharedSecret } = kem.encapsulate(Uint8Array.from(publicKey));
      return { ciphertext: Array.from(ciphertext), sharedSecret: Array.from(sharedSecret) };
    });
    return { valid, encapsulations };
  }, {
    message: Array.from(message),
    signature: Array.from(crypto.sign(null, message, signer.privateKey)),
    signer: raw(signer.publicKey),
    recipients: recipients.map(({ algorithm, publicKey }) => ({ algorithm, publicKey: raw(publicKey) })),
  });
  assert.equal(exchange.valid, true, "browser rejected the OpenSSL signature");
  for (const [i, { ciphertext, sharedSecret }] of exchange.encapsulations.entries()) {
    assert.deepEqual(crypto.decapsulate(recipients[i].privateKey, Buffer.from(ciphertext)), Buffer.from(sharedSecret));
  }
});
