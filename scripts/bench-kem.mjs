import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { kemInternal } from "../src/kem.mjs";
import { instantiateShake256 } from "../src/shake256.mjs";

const wasm = await readFile(new URL("../dist/shake256.wasm", import.meta.url));
const hash = await instantiateShake256(wasm);
const fixtures = JSON.parse(await readFile(new URL("../tests/kem/team-kats.json", import.meta.url)));
const hex = value => Uint8Array.from(Buffer.from(value, "hex"));
const batches = 7;
const results = {};

// Use fixed key seeds and accepted encapsulation randomness, including for McEliece.
// Counts keep batches long enough to time the fast operations independently of setup.
for (const [name, counts] of [
  ["ML-KEM-768", [500, 500, 500, 500]],
  ["ML-KEM-1024", [500, 500, 500, 500]],
  ["HQC-5", [6, 6, 6]],
  ["FrodoKEM-1344-SHAKE", [5, 5, 5]],
  ["Classic-McEliece-8192128", [1, 100, 4]],
]) {
  const api = kemInternal(hash, name);
  const fixture = fixtures[name]?.[0];
  assert.ok(fixture || name.startsWith("ML-KEM-"), `Missing upstream fixture for ${name}`);
  const seed = fixture ? hex(fixture.keyGen) : Uint8Array.from({ length: api.keyGenBytes }, (_, i) => i);
  const coins = fixture ? hex(fixture.encapsulate) : Uint8Array.from({ length: api.encapsulateBytes }, (_, i) => i);
  const { publicKey, secretKey } = api.keyGen(seed);
  const { ciphertext, sharedSecret } = api.encapsulate(publicKey, coins);
  assert.deepEqual(api.decapsulate(ciphertext, secretKey), sharedSecret);
  const operations = [
    ["keyGen", () => api.keyGen(seed)],
    ["encapsulate", () => api.encapsulate(publicKey, coins)],
    ["decapsulate", () => api.decapsulate(ciphertext, secretKey)],
  ];
  const prepared = name.startsWith("ML-KEM-") ? api.prepareDecapsulator(secretKey) : undefined;
  try {
    if (prepared) {
      assert.deepEqual(prepared.decapsulate(ciphertext), sharedSecret);
      operations.push(["prepared", () => prepared.decapsulate(ciphertext)]);
    }
    const samples = Object.fromEntries(operations.map(([label]) => [label, []]));
    for (let batch = -1; batch < batches; batch++) {
      for (let i = 0; i < operations.length; i++) {
        const index = (i + batch + 1) % operations.length;
        const [label, run] = operations[index];
        const start = performance.now();
        for (let j = 0; j < counts[index]; j++) run();
        if (batch >= 0) samples[label].push((performance.now() - start) / counts[index]);
      }
    }
    results[name] = samples;
  } finally {
    prepared?.destroy();
  }
}
console.log(JSON.stringify(results));
