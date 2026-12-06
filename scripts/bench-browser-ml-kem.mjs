import { createHash } from "node:crypto";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";
import { chromium } from "playwright-core";
import { server } from "./serve.mjs";

// Optional argument: a previous release with ML-KEM-1024, for paired comparisons.
const artifacts = {};
for (const [label, path] of [["release", "dist/shake256.wasm"], ["baseline", process.argv[2]]]) {
  if (!path) continue;
  const bytes = await readFile(path);
  artifacts[label] = {
    sha256: createHash("sha256").update(bytes).digest("hex"), raw: bytes.length,
    gzip: gzipSync(bytes, { level: 9 }).length,
    brotli: brotliCompressSync(bytes, { params: { [constants.BROTLI_PARAM_QUALITY]: 11 } }).length,
    encoded: bytes.toString("base64"),
  };
}
server.listen(0, "127.0.0.1");
await once(server, "listening");
const results = { unit: "microseconds per public API call", samples: [] };
try {
  for (let round = 0; round < 7; round++) {
    const browser = await chromium.launch({ channel: "chrome", executablePath: process.env.PQW_BROWSER_PATH });
    try {
      results.chrome = browser.version();
      const page = await browser.newPage();
      await page.goto(`http://127.0.0.1:${server.address().port}/`);
      results.samples.push(await page.evaluate(async ({ artifacts, round }) => {
        const { instantiateShake256 } = await import("/src/shake256.mjs");
        const { createKem } = await import("/src/kem.mjs");
        const cases = [];
        for (const [label, { encoded }] of Object.entries(artifacts)) {
          const wasm = await instantiateShake256(Uint8Array.from(atob(encoded), ch => ch.charCodeAt(0)));
          for (const rank of label === "baseline" ? [1024] : [768, 1024]) {
            const api = createKem(wasm, "ML-KEM-" + rank);
            const { publicKey, secretKey } = api.keyGen();
            const { sharedSecret, ciphertext } = api.encapsulate(publicKey);
            const prepared = api.prepareDecapsulator(secretKey);
            const recovered = prepared.decapsulate(ciphertext);
            if (!sharedSecret.every((b, i) => b === recovered[i])) {
              throw new Error("ML-KEM round trip failed");
            }
            cases.push({ id: label + rank, operations: {
              keyGen: api.keyGen, encapsulate: () => api.encapsulate(publicKey),
              decapsulate: () => api.decapsulate(ciphertext, secretKey),
              prepared: () => prepared.decapsulate(ciphertext),
            }, prepared });
          }
        }
        const samples = {};
        for (let batch = -1; batch < 7; batch++) {
          for (let i = 0; i < cases.length; i++) {
            const entry = cases[(round + batch + 1 + i) % cases.length];
            for (const [op, run] of Object.entries(entry.operations)) {
              const start = performance.now();
              for (let j = 0; j < 500; j++) run();
              const us = (performance.now() - start) * 2;
              if (batch >= 0) ((samples[entry.id] ??= {})[op] ??= []).push(us);
            }
          }
        }
        for (const entry of cases) entry.prepared.destroy();
        return Object.fromEntries(Object.entries(samples).map(([name, ops]) => [name,
          Object.fromEntries(Object.entries(ops).map(([op, xs]) => [op, xs.sort((a, b) => a - b)[3]]))]));
      }, { artifacts, round }));
    } finally {
      await browser.close();
    }
  }
} finally {
  server.close();
}
results.artifacts = Object.fromEntries(Object.entries(artifacts).map(([name, { encoded, ...meta }]) => [name, meta]));
console.log(JSON.stringify(results, null, 2));
